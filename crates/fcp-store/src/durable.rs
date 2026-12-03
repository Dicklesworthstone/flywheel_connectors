//! Crash-safe durable object and symbol stores backed by the filesystem.
//!
//! The durability contract is:
//! - every mutating operation is appended to a checksummed WAL and `sync_all()`ed
//!   before in-memory state changes become visible;
//! - checkpoints are written to a temp file in the target directory, `sync_all()`ed,
//!   atomically renamed into place, and the containing directory is fsynced on
//!   platforms that support directory sync;
//! - writers enforce the recovery size limits before appending a record or
//!   publishing a checkpoint, preserving the previous recovery chain on refusal;
//! - writable startup replays only checksum-valid WAL records and truncates an
//!   incomplete final append; malformed complete records fail closed without
//!   discarding their contents or any later records, including in unkeyed stores;
//! - recovery applies one WAL record at a time, so historical overwritten or
//!   deleted data does not accumulate in memory alongside the recovered state;
//! - observational opens never create, repair, or checkpoint files, and writable
//!   store handles retain exclusive OS ownership through admitted work.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use fcp_prelude::{ObjectId, ObjectPlacementPolicy, RetentionClass, StoredObject, ZoneId};
#[cfg(test)]
use parking_lot::Mutex as ParkingMutex;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

mod transaction;

use crate::coverage::SymbolDistribution;
use crate::error::{ObjectStoreError, SymbolStoreError};
use crate::object_id_verifier::ObjectIdVerifier;
use crate::object_store::{MemoryObjectStoreConfig, ObjectStore, retention_covers};
use crate::symbol_store::{
    MemorySymbolStoreConfig, ObjectSymbolMeta, StoredSymbol, SymbolMeta, SymbolSelection, SymbolStore,
    checked_symbol_storage_used, object_metadata_size, validate_source_symbols,
};

/// Legacy unkeyed envelope version. Reads accept it only when
/// `allow_legacy_unauth = true`. Writes use V1 only when no
/// `mac_key` is installed (preserving the pre-dgbtx call sites that
/// did not yet thread a per-store secret).
const SNAPSHOT_VERSION_V1: u32 = 1;
const WAL_VERSION_V1: u32 = 1;

/// Authenticated envelope version (bead flywheel_connectors-dgbtx).
/// V2 envelopes carry a keyed BLAKE3 MAC over `(version, seq, op)`
/// (or `(version, last_seq, payload)` for snapshots) instead of a
/// plain unkeyed BLAKE3 hash. A tamperer who can rewrite the on-disk
/// WAL/snapshot file can no longer forge a Delete/SetRetention record
/// without the per-store secret.
const SNAPSHOT_VERSION_V2: u32 = 2;
const WAL_VERSION_V2: u32 = 2;

const DEFAULT_CHECKPOINT_AFTER_OPS: u64 = 64;
const OBJECT_WRITER_LOCK_FILE: &str = "objects.writer.lock";
const SYMBOL_WRITER_LOCK_FILE: &str = "symbols.writer.lock";

#[derive(Clone, Copy, PartialEq, Eq)]
enum DurableAccess {
    ReadOnly,
    ReadWrite,
}

/// Maximum encoded bytes in a WAL record, including its final newline.
///
/// The serialized envelope contains a `StoredObject` whose body is a raw
/// `Vec<u8>` (capped at `fcp_cbor::MAX_CANONICAL_OBJECT_BYTES` = 64 MiB).
/// `serde_json` emits `Vec<u8>` as a JSON array of integers (~3-5×
/// inflation), so a worst-case legitimate envelope can reach ~320 MiB
/// before encoding overhead. 512 MiB leaves headroom for envelope
/// metadata and future field additions while still bounding recovery
/// memory: a torn write or adversarial single-line WAL cannot exhaust
/// memory by withholding the trailing newline.
///
/// Records exceeding this cap fail closed. The bounded reader cannot establish
/// that unseen bytes contain only an interrupted final append.
/// The writer enforces the same cap before opening the WAL for append.
const MAX_WAL_RECORD_BYTES: usize = 512 * 1024 * 1024;

/// Maximum encoded bytes in a snapshot, enforced by both writer and reader.
///
/// Same reasoning as `MAX_WAL_RECORD_BYTES` applied to a full
/// `ObjectSnapshot` / `SymbolSnapshot` payload, scaled for the typical
/// number of objects per checkpoint. Larger snapshots are rejected with
/// a clear error rather than OOM-killing the recovery process. An oversized
/// checkpoint must never replace a readable snapshot or clear its WAL.
const MAX_SNAPSHOT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct DurableObjectStoreConfig {
    /// Directory containing the store snapshot and WAL files.
    pub root_dir: PathBuf,
    /// Maximum durable object bytes allowed in the store.
    pub max_bytes: u64,
    /// Number of durable mutations between automatic checkpoints.
    pub checkpoint_after_ops: u64,
    /// Per-store MAC key for authenticated WAL / snapshot envelopes
    /// (bead flywheel_connectors-dgbtx). When set, every appended WAL
    /// record and every checkpointed snapshot is written with a V2
    /// envelope carrying a keyed BLAKE3 MAC (cryptographically
    /// equivalent to HMAC-SHA256) over `(version, seq, op)` or
    /// `(version, last_seq, payload)`. When absent, writes fall back
    /// to the legacy V1 unkeyed-checksum envelope (preserved so
    /// existing call sites keep working without code change).
    ///
    /// Operators should derive this key from the zone owner key —
    /// typically `HKDF(owner_key, info = b"fcp-store/durable/v2")` —
    /// so a process with file-system access cannot forge entries
    /// without also compromising the owner key.
    pub mac_key: Option<[u8; 32]>,
    /// Whether legacy V1 unkeyed envelopes are accepted on read when
    /// a `mac_key` is installed (bead flywheel_connectors-dgbtx). This
    /// is a one-shot migration knob: setting `true` lets a node load
    /// pre-dgbtx data, after which a `checkpoint()` rewrites everything
    /// as V2. Default `false` — any V1 envelope encountered with a
    /// `mac_key` set is treated as a tampering signal.
    ///
    /// When `mac_key` is `None`, this flag has no effect (all envelopes
    /// are V1 by definition).
    pub allow_legacy_unauth: bool,
}

impl DurableObjectStoreConfig {
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            max_bytes: MemoryObjectStoreConfig::default().max_bytes,
            checkpoint_after_ops: DEFAULT_CHECKPOINT_AFTER_OPS,
            mac_key: None,
            allow_legacy_unauth: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DurableSymbolStoreConfig {
    /// Directory containing the store snapshot and WAL files.
    pub root_dir: PathBuf,
    /// Maximum charged symbol and resident metadata bytes allowed in the store.
    pub max_bytes: u64,
    /// Local node ID used for coverage/distribution tracking.
    pub local_node_id: u64,
    /// Number of durable mutations between automatic checkpoints.
    pub checkpoint_after_ops: u64,
    /// Per-store MAC key for authenticated WAL / snapshot envelopes.
    /// See [`DurableObjectStoreConfig::mac_key`] for the threat model
    /// and key-derivation guidance — symbol-store WAL `DeleteObject` /
    /// `DeleteSymbol` records pose the same forgery risk as object-store
    /// `Delete` / `SetRetention` and inherit the same defence.
    pub mac_key: Option<[u8; 32]>,
    /// Whether legacy V1 unkeyed envelopes are accepted on read when
    /// `mac_key` is installed. See
    /// [`DurableObjectStoreConfig::allow_legacy_unauth`].
    pub allow_legacy_unauth: bool,
}

impl DurableSymbolStoreConfig {
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        let defaults = MemorySymbolStoreConfig::default();
        Self {
            root_dir: root_dir.into(),
            max_bytes: defaults.max_bytes,
            local_node_id: defaults.local_node_id,
            checkpoint_after_ops: DEFAULT_CHECKPOINT_AFTER_OPS,
            mac_key: None,
            allow_legacy_unauth: false,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct SnapshotEnvelope<T> {
    version: u32,
    last_seq: u64,
    checksum: [u8; 32],
    payload: T,
}

#[derive(Debug, Serialize, Deserialize)]
struct WalEnvelope<T> {
    version: u32,
    seq: u64,
    checksum: [u8; 32],
    op: T,
}

#[derive(Debug, Default)]
struct DurableObjectState {
    objects: HashMap<ObjectId, StoredObject>,
    zone_index: HashMap<ZoneId, Vec<ObjectId>>,
    used_bytes: u64,
    // An unsuccessful append may already have changed the WAL. Refuse later
    // writes until recovery rather than acknowledge data behind an uncertain tail.
    write_fence: Option<String>,
    // The disk worker owns a state guard until the complete transaction exits.
    // Keeping the OS lock here therefore outlives a cancelled waiter and the
    // last external store handle. The stable lock file is never replaced.
    _writer_lock: Option<File>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Snapshot<T> {
    objects: Vec<T>,
}

type ObjectSnapshot = Snapshot<StoredObject>;

#[derive(Debug, Clone, Serialize, Deserialize)]
enum ObjectWalOp {
    Put(Box<StoredObject>),
    Delete {
        object_id: ObjectId,
    },
    SetRetention {
        object_id: ObjectId,
        retention: RetentionClass,
    },
}

/// A durable object store with serialized, cancellation-safe transactions.
///
/// Once a mutation or checkpoint is admitted to its disk worker, dropping the
/// caller stops waiting but does not cancel that transaction. Reads and later
/// writes wait for its WAL, memory, and checkpoint work to finish. A failed WAL
/// append fences subsequent mutations and checkpoints until the store is reopened
/// and its durable state is recovered.
pub struct DurableObjectStore {
    state: Arc<Mutex<DurableObjectState>>,
    config: DurableObjectStoreConfig,
    write_guard: Arc<Mutex<()>>,
    last_seq: Arc<AtomicU64>,
    ops_since_checkpoint: Arc<AtomicU64>,
    snapshot_path: PathBuf,
    wal_path: PathBuf,
    /// Optional content-id verifier. When set, every runtime `put`,
    /// every WAL record replayed at startup, and every snapshot entry
    /// is routed through `verifier.verify(&object)` before touching
    /// in-memory state. Closes the attacker-chosen-id injection vector
    /// documented in bead flywheel_connectors-4g0qr.
    verifier: Option<Arc<dyn ObjectIdVerifier>>,
    access: DurableAccess,
}

#[derive(Debug, Clone)]
struct DurableObjectSymbols {
    meta: ObjectSymbolMeta,
    symbols: HashMap<u32, StoredSymbol>,
}

#[derive(Debug, Default)]
struct DurableSymbolState {
    objects: HashMap<ObjectId, DurableObjectSymbols>,
    used_bytes: u64,
    // A failed append can leave a complete record or a torn tail on disk.
    // Only reopening and replaying the WAL can establish the committed state.
    write_fence: Option<String>,
    // Admitted disk work retains this state even when every external store
    // handle is dropped, so OS ownership must live here too.
    _writer_lock: Option<File>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistentStoredSymbol<M = SymbolMeta, D = Vec<u8>> {
    meta: M,
    data: D,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SymbolSnapshotEntry<M = ObjectSymbolMeta, S = PersistentStoredSymbol> {
    meta: M,
    symbols: Vec<S>,
}

type SymbolSnapshot = Snapshot<SymbolSnapshotEntry>;
type BorrowedSymbolEntry<'a> =
    SymbolSnapshotEntry<&'a ObjectSymbolMeta, PersistentStoredSymbol<&'a SymbolMeta, &'a [u8]>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
enum SymbolWalOp {
    PutObjectMeta(ObjectSymbolMeta),
    PutSymbol(PersistentStoredSymbol),
    DeleteObject { object_id: ObjectId },
    DeleteSymbol { object_id: ObjectId, esi: u32 },
}

/// A durable symbol store with exclusive ownership of its snapshot and WAL.
///
/// Share one `Arc` within a process. Independent observational access is
/// available through [`Self::open_read_only`]. Object and symbol stores have
/// separate writer locks and may share a directory. A failed WAL append fences
/// further mutations and checkpoints until the store is reopened and recovered.
/// Admitted mutations and checkpoints finish on a blocking worker even if their
/// caller is cancelled. Reads and later writes wait asynchronously for the
/// complete transaction; they never observe a partially published mutation.
pub struct DurableSymbolStore {
    state: Arc<Mutex<DurableSymbolState>>,
    config: DurableSymbolStoreConfig,
    write_guard: Arc<Mutex<()>>,
    last_seq: Arc<AtomicU64>,
    ops_since_checkpoint: Arc<AtomicU64>,
    snapshot_path: PathBuf,
    wal_path: PathBuf,
    access: DurableAccess,
}

impl DurableObjectState {
    fn ensure_writable(&self) -> Result<(), ObjectStoreError> {
        if let Some(reason) = &self.write_fence {
            return Err(ObjectStoreError::Io(format!(
                "durable object WAL requires recovery after a failed append; reopen the store before writing: {reason}"
            )));
        }
        Ok(())
    }

    fn object_size(object: &StoredObject) -> u64 {
        // Keep durable quota accounting aligned with the in-memory object
        // store: charge the exact canonical object bytes rather than the old
        // body-plus-512 estimate. Header-heavy objects can otherwise bypass
        // max_bytes by putting most of their payload in refs/placement.
        const MAX_CANONICAL_FALLBACK: u64 = 64 * 1024 * 1024;

        match StoredObject::canonical_bytes(&object.header, &object.body) {
            Ok(bytes) => bytes.len() as u64,
            Err(_) => MAX_CANONICAL_FALLBACK,
        }
    }

    fn from_snapshot(
        snapshot: ObjectSnapshot,
        verifier: Option<&dyn ObjectIdVerifier>,
        max_bytes: u64,
    ) -> Result<Self, ObjectStoreError> {
        let mut state = Self::default();
        for object in snapshot.objects {
            // Defense-in-depth: reject snapshot entries whose header is
            // not canonically encodable or whose total size exceeds
            // `MAX_CANONICAL_OBJECT_BYTES`. A snapshot file is on-disk
            // attacker-reachable (compromised host, restored backup,
            // imported from another node), so the recovery path must
            // not implicitly trust per-object structure.
            object.validate_structure().map_err(|err| {
                ObjectStoreError::Io(format!(
                    "invalid object structure in snapshot for {}: {err}",
                    object.object_id
                ))
            })?;
            // When a verifier is installed, enforce the content-id
            // binding on every snapshot entry. A forged snapshot
            // (restored-from-tampered-backup, malicious import) must
            // NOT survive load — the forged record is refused here and
            // effectively dropped from the recovered state.
            if let Some(verifier) = verifier {
                verifier.verify(&object)?;
            }
            if state.objects.contains_key(&object.object_id) {
                return Err(ObjectStoreError::AlreadyExists(object.object_id));
            }
            if state
                .used_bytes
                .checked_add(Self::object_size(&object))
                .is_none_or(|next| next > max_bytes)
            {
                return Err(ObjectStoreError::QuotaExceeded {
                    used: state.used_bytes,
                    max: max_bytes,
                });
            }

            // `insert_loaded` is the sole `used_bytes` accounting site (it is
            // also what WAL replay uses via `apply_loaded_mutation`), so it
            // already charges this object's size. Adding it here as well
            // double-counted every snapshot-recovered object, inflating
            // `used_bytes` to 2× actual on restart and silently halving the
            // store's usable quota. `DurableSymbolState::from_snapshot` counts
            // once via `load_entry`; this now matches it.
            state.insert_loaded(object);
        }
        Ok(state)
    }

    // The checkpoint worker holds the state guard through publication. Only
    // the sorted index needs new storage, even when bodies fill the quota.
    fn to_snapshot(&self) -> Snapshot<&StoredObject> {
        let mut objects: Vec<_> = self.objects.values().collect();
        objects.sort_unstable_by_key(|object| object.object_id);
        Snapshot { objects }
    }

    fn insert_loaded(&mut self, object: StoredObject) {
        let object_id = object.object_id;
        let zone_id = object.header.zone_id.clone();
        self.used_bytes = self.used_bytes.saturating_add(Self::object_size(&object));
        self.zone_index.entry(zone_id).or_default().push(object_id);
        self.objects.insert(object_id, object);
    }

    fn validate_mutation(&self, op: &ObjectWalOp, max_bytes: u64) -> Result<(), ObjectStoreError> {
        match op {
            ObjectWalOp::Put(object) => {
                // Reject malformed or oversized objects before they reach
                // either the WAL or the in-memory map. Closes the gap that
                // bead flywheel_connectors-4g0qr documented: a peer (or
                // any process with WAL write access) could previously
                // smuggle in a `Put` whose `body` exceeds
                // `MAX_CANONICAL_OBJECT_BYTES` or whose `header` is not
                // canonically encodable. Full content-ID verification
                // requires the zone's `ObjectIdKey` and is the runtime
                // caller's responsibility.
                object.validate_structure().map_err(|err| {
                    ObjectStoreError::Io(format!("invalid object structure: {err}"))
                })?;
                if self.objects.contains_key(&object.object_id) {
                    return Err(ObjectStoreError::AlreadyExists(object.object_id));
                }
                let size = Self::object_size(object);
                if self
                    .used_bytes
                    .checked_add(size)
                    .is_none_or(|next| next > max_bytes)
                {
                    return Err(ObjectStoreError::QuotaExceeded {
                        used: self.used_bytes,
                        max: max_bytes,
                    });
                }
                Ok(())
            }
            ObjectWalOp::Delete { object_id } | ObjectWalOp::SetRetention { object_id, .. } => {
                if self.objects.contains_key(object_id) {
                    Ok(())
                } else {
                    Err(ObjectStoreError::NotFound(*object_id))
                }
            }
        }
    }

    fn apply_loaded_mutation(&mut self, op: ObjectWalOp) -> Result<(), ObjectStoreError> {
        match op {
            ObjectWalOp::Put(object) => {
                if self.objects.contains_key(&object.object_id) {
                    return Err(ObjectStoreError::AlreadyExists(object.object_id));
                }
                self.insert_loaded(*object);
                Ok(())
            }
            ObjectWalOp::Delete { object_id } => self.delete_unchecked(&object_id),
            ObjectWalOp::SetRetention {
                object_id,
                retention,
            } => self.set_retention_unchecked(&object_id, retention),
        }
    }

    fn delete_unchecked(&mut self, object_id: &ObjectId) -> Result<(), ObjectStoreError> {
        let object = self
            .objects
            .remove(object_id)
            .ok_or(ObjectStoreError::NotFound(*object_id))?;
        let zone_id = object.header.zone_id.clone();
        self.used_bytes = self.used_bytes.saturating_sub(Self::object_size(&object));
        let remove_zone_entry = if let Some(ids) = self.zone_index.get_mut(&zone_id) {
            ids.retain(|candidate| candidate != object_id);
            ids.is_empty()
        } else {
            false
        };
        if remove_zone_entry {
            self.zone_index.remove(&zone_id);
        }
        Ok(())
    }

    fn set_retention_unchecked(
        &mut self,
        object_id: &ObjectId,
        retention: RetentionClass,
    ) -> Result<(), ObjectStoreError> {
        let object = self
            .objects
            .get_mut(object_id)
            .ok_or(ObjectStoreError::NotFound(*object_id))?;
        object.storage.retention = retention;
        Ok(())
    }
}

impl DurableSymbolState {
    fn ensure_writable(&self) -> Result<(), SymbolStoreError> {
        if let Some(reason) = &self.write_fence {
            return Err(SymbolStoreError::Io(format!(
                "durable symbol WAL requires recovery after a failed append; reopen the store before writing: {reason}"
            )));
        }
        Ok(())
    }

    const fn symbol_size(symbol: &StoredSymbol) -> u64 {
        #[allow(clippy::cast_possible_truncation)]
        let size = symbol.data.len() as u64 + 64;
        size
    }

    fn has_required_symbols(symbol_count: usize, source_symbols: u32) -> bool {
        u32::try_from(symbol_count).map_or(true, |count| count >= source_symbols)
    }

    fn symbol_matches_meta(meta: &ObjectSymbolMeta, symbol: &StoredSymbol) -> bool {
        symbol.meta.object_id == meta.object_id
            && symbol.meta.zone_id == meta.zone_id
            && symbol.data.len() == usize::from(meta.oti.symbol_size)
    }

    fn scrub_corrupt_symbols_locked(object: &mut DurableObjectSymbols) -> u64 {
        let mut removed_bytes = 0_u64;
        object.symbols.retain(|_, symbol| {
            let keep = Self::symbol_matches_meta(&object.meta, symbol);
            if !keep {
                removed_bytes = removed_bytes.saturating_add(Self::symbol_size(symbol));
            }
            keep
        });
        removed_bytes
    }

    fn scrub_corrupt_symbols(&mut self) -> u64 {
        let mut removed_bytes = 0_u64;
        for object in self.objects.values_mut() {
            removed_bytes =
                removed_bytes.saturating_add(Self::scrub_corrupt_symbols_locked(object));
        }
        self.used_bytes = self.used_bytes.saturating_sub(removed_bytes);
        removed_bytes
    }

    fn scrub_object_if_present(&mut self, object_id: &ObjectId) -> bool {
        let removed_bytes = {
            let Some(object) = self.objects.get_mut(object_id) else {
                return false;
            };
            Self::scrub_corrupt_symbols_locked(object)
        };

        // Keep the scrub and quota repair inside one state-lock scope so a
        // concurrent durable write cannot validate against stale `used_bytes`
        // after a read path removes corrupt symbols.
        if removed_bytes > 0 {
            self.used_bytes = self.used_bytes.saturating_sub(removed_bytes);
        }

        true
    }

    fn from_snapshot(snapshot: SymbolSnapshot, max_bytes: u64) -> Result<Self, SymbolStoreError> {
        let mut state = Self::default();
        for entry in snapshot.objects {
            validate_source_symbols(&entry.meta)?;
            state.load_entry(entry, max_bytes)?;
        }
        state.scrub_corrupt_symbols();
        Ok(state)
    }

    fn to_snapshot(&self) -> Snapshot<BorrowedSymbolEntry<'_>> {
        let mut objects = self
            .objects
            .values()
            .map(|object| {
                let mut symbols: Vec<_> = object
                    .symbols
                    .values()
                    .map(|symbol| PersistentStoredSymbol {
                        meta: &symbol.meta,
                        data: symbol.data.as_ref(),
                    })
                    .collect();
                symbols.sort_unstable_by_key(|symbol| symbol.meta.esi);
                SymbolSnapshotEntry {
                    meta: &object.meta,
                    symbols,
                }
            })
            .collect::<Vec<_>>();
        objects.sort_unstable_by_key(|entry| entry.meta.object_id);
        Snapshot { objects }
    }

    fn load_entry(
        &mut self,
        entry: SymbolSnapshotEntry,
        max_bytes: u64,
    ) -> Result<(), SymbolStoreError> {
        let meta = entry.meta;
        if self.objects.contains_key(&meta.object_id) {
            return Err(SymbolStoreError::InvalidSymbol {
                reason: format!("Duplicate snapshot metadata for object {}", meta.object_id),
            });
        }
        let mut next_used =
            checked_symbol_storage_used(self.used_bytes, object_metadata_size(&meta), max_bytes)?;
        let mut symbols: HashMap<u32, StoredSymbol> = HashMap::new();
        for symbol in entry.symbols {
            let stored = StoredSymbol {
                meta: symbol.meta,
                data: Bytes::from(symbol.data),
            };
            // Preserve snapshot corruption scrubbing without charging discarded
            // bytes or allowing them to consume quota before valid data loads.
            if !Self::symbol_matches_meta(&meta, &stored) {
                continue;
            }
            if let Some(existing) = symbols.get(&stored.meta.esi) {
                if existing.data != stored.data {
                    return Err(SymbolStoreError::InvalidSymbol {
                        reason: format!(
                            "Conflicting snapshot symbol for object {} esi {}",
                            meta.object_id, stored.meta.esi
                        ),
                    });
                }
                continue;
            }
            next_used =
                checked_symbol_storage_used(next_used, Self::symbol_size(&stored), max_bytes)?;
            symbols.insert(stored.meta.esi, stored);
        }
        self.objects
            .insert(meta.object_id, DurableObjectSymbols { meta, symbols });
        self.used_bytes = next_used;
        Ok(())
    }

    fn validate_mutation(&self, op: &SymbolWalOp, max_bytes: u64) -> Result<(), SymbolStoreError> {
        match op {
            SymbolWalOp::PutObjectMeta(meta) => {
                validate_source_symbols(meta)?;
                if let Some(object) = self.objects.get(&meta.object_id) {
                    if object.meta != *meta {
                        return Err(SymbolStoreError::InvalidSymbol {
                            reason: format!("Metadata mismatch for object {}", meta.object_id),
                        });
                    }
                    return Ok(());
                }
                checked_symbol_storage_used(
                    self.used_bytes,
                    object_metadata_size(meta),
                    max_bytes,
                )?;
                Ok(())
            }
            SymbolWalOp::PutSymbol(symbol) => {
                let object = self
                    .objects
                    .get(&symbol.meta.object_id)
                    .ok_or(SymbolStoreError::ObjectNotFound(symbol.meta.object_id))?;
                let expected_size = usize::from(object.meta.oti.symbol_size);
                if symbol.data.len() != expected_size {
                    return Err(SymbolStoreError::InvalidSymbol {
                        reason: format!(
                            "Symbol size mismatch: expected {}, got {}",
                            expected_size,
                            symbol.data.len()
                        ),
                    });
                }
                if symbol.meta.zone_id != object.meta.zone_id {
                    return Err(SymbolStoreError::InvalidSymbol {
                        reason: format!(
                            "Symbol zone mismatch: expected {}, got {}",
                            object.meta.zone_id, symbol.meta.zone_id
                        ),
                    });
                }
                if let Some(existing) = object.symbols.get(&symbol.meta.esi) {
                    // Idempotent when bytes match; conflicting bytes signal a
                    // crafted-symbol forgery or on-wire corruption and must be
                    // surfaced instead of silently dropped (see symbol_store.rs
                    // put_symbol for the full threat model — silent drop would
                    // let a poisoned ESI block every honest later write and
                    // permanently deny repair).
                    if existing.data.as_ref() == symbol.data.as_slice() {
                        return Ok(());
                    }
                    return Err(SymbolStoreError::InvalidSymbol {
                        reason: format!(
                            "conflicting symbol for object {} esi {}: stored bytes differ from incoming",
                            symbol.meta.object_id, symbol.meta.esi
                        ),
                    });
                }
                let stored = StoredSymbol {
                    meta: symbol.meta.clone(),
                    data: Bytes::copy_from_slice(&symbol.data),
                };
                let size = Self::symbol_size(&stored);
                checked_symbol_storage_used(self.used_bytes, size, max_bytes)?;
                Ok(())
            }
            SymbolWalOp::DeleteObject { object_id } => {
                if self.objects.contains_key(object_id) {
                    Ok(())
                } else {
                    Err(SymbolStoreError::ObjectNotFound(*object_id))
                }
            }
            SymbolWalOp::DeleteSymbol { object_id, esi } => {
                let object = self
                    .objects
                    .get(object_id)
                    .ok_or(SymbolStoreError::ObjectNotFound(*object_id))?;
                if object.symbols.contains_key(esi) {
                    Ok(())
                } else {
                    Err(SymbolStoreError::NotFound {
                        object_id: *object_id,
                        esi: *esi,
                    })
                }
            }
        }
    }

    fn apply_loaded_mutation(&mut self, op: SymbolWalOp) -> Result<(), SymbolStoreError> {
        match op {
            SymbolWalOp::PutObjectMeta(meta) => self.apply_put_object_meta(meta),
            SymbolWalOp::PutSymbol(symbol) => self.apply_put_symbol(symbol),
            SymbolWalOp::DeleteObject { object_id } => self.apply_delete_object(&object_id),
            SymbolWalOp::DeleteSymbol { object_id, esi } => {
                self.apply_delete_symbol(&object_id, esi)
            }
        }
    }

    fn apply_put_object_meta(&mut self, meta: ObjectSymbolMeta) -> Result<(), SymbolStoreError> {
        validate_source_symbols(&meta)?;
        if let Some(existing) = self.objects.get(&meta.object_id) {
            if existing.meta != meta {
                return Err(SymbolStoreError::InvalidSymbol {
                    reason: format!("Metadata mismatch for object {}", meta.object_id),
                });
            }
            return Ok(());
        }

        let object_id = meta.object_id;
        let next_used =
            checked_symbol_storage_used(self.used_bytes, object_metadata_size(&meta), u64::MAX)?;
        // Metadata-only objects need no symbol buckets. Live admission and
        // replay charge the same metadata bytes before growing any map.
        self.objects.insert(
            object_id,
            DurableObjectSymbols {
                meta,
                symbols: HashMap::new(),
            },
        );
        self.used_bytes = next_used;
        Ok(())
    }

    fn apply_put_symbol(&mut self, symbol: PersistentStoredSymbol) -> Result<(), SymbolStoreError> {
        let object = self
            .objects
            .get_mut(&symbol.meta.object_id)
            .ok_or(SymbolStoreError::ObjectNotFound(symbol.meta.object_id))?;
        if let Some(existing) = object.symbols.get(&symbol.meta.esi) {
            // Replay path: validate_mutation rejects conflicts before WAL
            // append, so a correctly-formed WAL only contains idempotent
            // duplicates. A bytewise mismatch here implies a replay against
            // a snapshot-plus-WAL sequence that contains corrupted or
            // tampered entries; treat as InvalidSymbol rather than silently
            // masking either the stored or the replayed payload.
            if existing.data.as_ref() == symbol.data.as_slice() {
                return Ok(());
            }
            return Err(SymbolStoreError::InvalidSymbol {
                reason: format!(
                    "conflicting symbol for object {} esi {} during replay",
                    symbol.meta.object_id, symbol.meta.esi
                ),
            });
        }
        let stored = StoredSymbol {
            meta: symbol.meta,
            data: Bytes::from(symbol.data),
        };
        self.used_bytes =
            checked_symbol_storage_used(self.used_bytes, Self::symbol_size(&stored), u64::MAX)?;
        object.symbols.insert(stored.meta.esi, stored);
        Ok(())
    }

    fn apply_delete_object(&mut self, object_id: &ObjectId) -> Result<(), SymbolStoreError> {
        let object = self
            .objects
            .remove(object_id)
            .ok_or(SymbolStoreError::ObjectNotFound(*object_id))?;
        let total_size = object.symbols.values().map(Self::symbol_size).sum::<u64>()
            + object_metadata_size(&object.meta);
        self.used_bytes = self.used_bytes.saturating_sub(total_size);
        Ok(())
    }

    fn apply_delete_symbol(
        &mut self,
        object_id: &ObjectId,
        esi: u32,
    ) -> Result<(), SymbolStoreError> {
        let object = self
            .objects
            .get_mut(object_id)
            .ok_or(SymbolStoreError::ObjectNotFound(*object_id))?;
        // Tolerate "symbol already absent": after `record_mutation`'s
        // read-locked validate, a concurrent reader can take the write
        // lock and run `scrub_object_if_present`, which removes any
        // size-mismatched (corrupt) symbol. If `esi` was that symbol,
        // the WAL entry is already on disk and apply must converge on
        // the requested post-condition (esi absent) instead of
        // returning NotFound. Public delete_symbol still surfaces
        // NotFound for symbols that never existed because validate
        // runs before WAL append. The same tolerance keeps WAL replay
        // robust against snapshots that already had the corrupt
        // symbol scrubbed at load time.
        if let Some(symbol) = object.symbols.remove(&esi) {
            self.used_bytes = self.used_bytes.saturating_sub(Self::symbol_size(&symbol));
        }
        Ok(())
    }
}

impl DurableObjectStore {
    /// Open or create a crash-safe durable object store with exclusive ownership.
    ///
    /// Other writable opens of the same directory fail until this handle and
    /// all its admitted disk workers finish. Share one `Arc` within a process;
    /// use [`Self::open_read_only`] for independent observational access.
    ///
    /// # Errors
    /// Returns an error if exclusive ownership is unavailable or the
    /// snapshot/WAL cannot be read or synced.
    pub fn open(config: DurableObjectStoreConfig) -> Result<Self, ObjectStoreError> {
        Self::open_with_verifier(config, None)
    }

    /// Open the durable store with an installed content-id verifier.
    ///
    /// The verifier is applied to every snapshot entry and every WAL
    /// record during replay, and to every runtime `put` thereafter.
    /// Any `StoredObject` whose claimed `object_id` does not match
    /// `derive_id(&header, &body, zone_key)` is rejected at the
    /// boundary — before it reaches the in-memory map. This is the
    /// concrete defense against the attacker-chosen-id injection
    /// vector from bead flywheel_connectors-4g0qr, where a process
    /// with WAL write access could previously inject a forged record
    /// that `apply_loaded_mutation` accepted without verification.
    ///
    /// Pass `None` to preserve the legacy "structural checks only"
    /// behaviour (equivalent to calling [`Self::open`]).
    ///
    /// # Errors
    /// Returns an error if the snapshot/WAL cannot be read or synced,
    /// or if any replayed record fails verification.
    pub fn open_with_verifier(
        config: DurableObjectStoreConfig,
        verifier: Option<Arc<dyn ObjectIdVerifier>>,
    ) -> Result<Self, ObjectStoreError> {
        Self::open_with_access(config, verifier, DurableAccess::ReadWrite)
    }

    /// Open an exclusive writer with verified object IDs and bounded recovery.
    ///
    /// The snapshot and WAL share an encoded input budget, including historical
    /// records and a torn final append. Live objects must fit `config.max_bytes`
    /// throughout replay. Recovery may repair a torn tail only after the budget,
    /// envelope, and object checks succeed. The verifier also checks future puts.
    /// The input budget applies at open time, independently of future WAL growth.
    ///
    /// # Errors
    /// Returns writer-open or verification errors, or rejects a zero input
    /// budget, excessive encoded input, or a recovered state over quota.
    pub fn open_with_verifier_bounded(
        config: DurableObjectStoreConfig,
        verifier: Arc<dyn ObjectIdVerifier>,
        max_recovery_bytes: u64,
    ) -> Result<Self, ObjectStoreError> {
        if max_recovery_bytes == 0 {
            return Err(object_io("writer recovery byte budget must be nonzero"));
        }
        Self::open_with_recovery_budget(
            config,
            Some(verifier),
            DurableAccess::ReadWrite,
            Some(max_recovery_bytes),
            None,
        )
    }

    /// Read a fixed, validated view of an existing durable object store.
    ///
    /// This never creates directories or files, acquires writer ownership,
    /// truncates a WAL, or checkpoints. An incomplete final WAL record is
    /// rejected without repair. A concurrent checkpoint that shortens the
    /// captured WAL can require a retry. The view does not follow later writes.
    /// Reopen to observe later commits, and select trusted exact object IDs
    /// when using this view to export state.
    ///
    /// Every mutation and explicit checkpoint on the returned handle is refused.
    ///
    /// # Errors
    /// Returns an error for a missing directory, unreadable files, invalid
    /// authenticated data, or a snapshot/WAL sequence that cannot be reconciled.
    pub fn open_read_only(config: DurableObjectStoreConfig) -> Result<Self, ObjectStoreError> {
        Self::open_read_only_with_verifier(config, None)
    }

    /// Read an observational view under one snapshot-plus-WAL input budget.
    ///
    /// Successful recovery consumes at most `max_recovery_bytes` encoded bytes,
    /// including historical WAL records already covered by the snapshot. A
    /// snapshot growth race may read one extra byte to detect overflow. Both
    /// metadata and actual reads are bounded before decoding; a moving WAL EOF
    /// cannot extend the captured view. Recovered live objects must also fit
    /// `config.max_bytes`. No files are created, repaired, locked or checkpointed.
    ///
    /// # Errors
    /// Returns observational-open errors, or an error for a zero input budget,
    /// excess encoded input, or recovered objects exceeding the storage quota.
    pub fn open_read_only_bounded(
        config: DurableObjectStoreConfig,
        max_recovery_bytes: u64,
    ) -> Result<Self, ObjectStoreError> {
        if max_recovery_bytes == 0 {
            return Err(object_io("read-only recovery byte budget must be nonzero"));
        }
        Self::open_with_recovery_budget(
            config,
            None,
            DurableAccess::ReadOnly,
            Some(max_recovery_bytes),
            None,
        )
    }

    /// Read a bounded view while excluding cooperating object-store writers.
    ///
    /// The existing writer-lock file is opened read-only. A nonblocking shared
    /// lock spans recovery and remains held until the returned store is dropped.
    /// Multiple observers may coexist. This only covers the local object store
    /// and proves nothing about connector work outside it or subsequent writes.
    ///
    /// # Errors
    /// Returns an error for an absent or busy lock, or any bounded recovery
    /// failure. Does not create files or repair an incomplete WAL.
    pub fn open_read_only_writer_excluded_bounded(
        config: DurableObjectStoreConfig,
        max_recovery_bytes: u64,
    ) -> Result<Self, ObjectStoreError> {
        if max_recovery_bytes == 0 {
            return Err(object_io("read-only recovery byte budget must be nonzero"));
        }
        let lock = acquire_object_observer_lock(&config.root_dir).map_err(object_io)?;
        Self::open_with_recovery_budget(
            config,
            None,
            DurableAccess::ReadOnly,
            Some(max_recovery_bytes),
            Some(lock),
        )
    }

    /// Open an observational view and verify every recovered object's content ID.
    ///
    /// This has the no-write and fixed-view semantics of [`Self::open_read_only`].
    ///
    /// # Errors
    /// Returns the observational-open errors or a verifier rejection.
    pub fn open_read_only_with_verifier(
        config: DurableObjectStoreConfig,
        verifier: Option<Arc<dyn ObjectIdVerifier>>,
    ) -> Result<Self, ObjectStoreError> {
        Self::open_with_access(config, verifier, DurableAccess::ReadOnly)
    }

    fn open_with_access(
        config: DurableObjectStoreConfig,
        verifier: Option<Arc<dyn ObjectIdVerifier>>,
        access: DurableAccess,
    ) -> Result<Self, ObjectStoreError> {
        Self::open_with_recovery_budget(config, verifier, access, None, None)
    }

    fn open_with_recovery_budget(
        config: DurableObjectStoreConfig,
        verifier: Option<Arc<dyn ObjectIdVerifier>>,
        access: DurableAccess,
        max_recovery_bytes: Option<u64>,
        observer_lock: Option<File>,
    ) -> Result<Self, ObjectStoreError> {
        let writer_lock = if access == DurableAccess::ReadWrite {
            fs::create_dir_all(&config.root_dir).map_err(object_io)?;
            sync_parent_dir(&config.root_dir).map_err(object_io)?;
            Some(
                acquire_writer_lock(&config.root_dir, OBJECT_WRITER_LOCK_FILE, "object")
                    .map_err(object_io)?,
            )
        } else {
            require_store_directory(&config.root_dir).map_err(object_io)?;
            observer_lock
        };

        let snapshot_path = config.root_dir.join("objects.snapshot.json");
        let wal_path = config.root_dir.join("objects.wal.jsonl");
        let (mut state, last_seq) = load_durable_object_state(
            &snapshot_path,
            &wal_path,
            verifier.as_deref(),
            config.mac_key.as_ref(),
            config.allow_legacy_unauth,
            access,
            max_recovery_bytes,
            if max_recovery_bytes.is_some() {
                config.max_bytes
            } else {
                u64::MAX
            },
        )?;
        #[allow(clippy::used_underscore_binding)]
        {
            state._writer_lock = writer_lock;
        }

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            config,
            write_guard: Arc::new(Mutex::new(())),
            last_seq: Arc::new(AtomicU64::new(last_seq)),
            ops_since_checkpoint: Arc::new(AtomicU64::new(0)),
            snapshot_path,
            wal_path,
            verifier,
            access,
        })
    }

    /// Force an immediate checkpoint and WAL compaction.
    ///
    /// # Errors
    /// Returns an error if the snapshot cannot be durably written or the WAL
    /// requires recovery after a failed append.
    pub async fn checkpoint(&self) -> Result<(), ObjectStoreError> {
        self.require_writable()?;
        let snapshot_path = self.snapshot_path.clone();
        let wal_path = self.wal_path.clone();
        let last_seq = Arc::clone(&self.last_seq);
        let ops_since_checkpoint = Arc::clone(&self.ops_since_checkpoint);
        let mac_key = self.config.mac_key;
        transaction::run(
            Arc::clone(&self.state),
            Arc::clone(&self.write_guard),
            move |state| {
                state.ensure_writable()?;
                let last_seq = last_seq.load(Ordering::SeqCst);
                Self::checkpoint_state(
                    state,
                    &snapshot_path,
                    &wal_path,
                    last_seq,
                    mac_key.as_ref(),
                    MAX_SNAPSHOT_BYTES,
                )?;
                ops_since_checkpoint.store(0, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .map_err(|error| object_io(format!("durable object checkpoint task failed: {error}")))?
    }

    fn checkpoint_state(
        state: &DurableObjectState,
        snapshot_path: &Path,
        wal_path: &Path,
        last_seq: u64,
        mac_key: Option<&[u8; 32]>,
        max_snapshot_bytes: u64,
    ) -> Result<(), ObjectStoreError> {
        let snapshot = state.to_snapshot();
        write_snapshot(
            snapshot_path,
            last_seq,
            &snapshot,
            mac_key,
            max_snapshot_bytes,
        )
        .map_err(object_io_durable)?;
        clear_wal(wal_path).map_err(object_io)?;
        Ok(())
    }

    async fn record_mutation(
        &self,
        op: ObjectWalOp,
        max_record_bytes: usize,
    ) -> Result<(), ObjectStoreError> {
        self.record_mutation_if(op, max_record_bytes, |_| Ok(true))
            .await
            .map(|_| ())
    }

    async fn record_mutation_if<F>(
        &self,
        op: ObjectWalOp,
        max_record_bytes: usize,
        should_apply: F,
    ) -> Result<Option<u64>, ObjectStoreError>
    where
        F: FnOnce(&DurableObjectState) -> Result<bool, ObjectStoreError> + Send + 'static,
    {
        self.require_writable()?;
        let config = self.config.clone();
        let snapshot_path = self.snapshot_path.clone();
        let wal_path = self.wal_path.clone();
        let last_seq = Arc::clone(&self.last_seq);
        let ops_since_checkpoint = Arc::clone(&self.ops_since_checkpoint);
        let verifier = self.verifier.clone();
        transaction::run(
            Arc::clone(&self.state),
            Arc::clone(&self.write_guard),
            move |state| {
                state.ensure_writable()?;
                if !should_apply(state)? {
                    return Ok(None);
                }
                // Preserve content-ID verification before duplicate/structural
                // checks, and finish the complete transaction in this worker.
                if let (Some(verifier), ObjectWalOp::Put(object)) = (verifier.as_ref(), &op) {
                    verifier.verify(object)?;
                }
                state.validate_mutation(&op, config.max_bytes)?;
                let seq = last_seq.load(Ordering::SeqCst).checked_add(1).ok_or_else(|| {
                    ObjectStoreError::Io("durable object WAL sequence is exhausted".to_string())
                })?;
                if let Err(error) = append_wal_record(
                    &wal_path,
                    seq,
                    &op,
                    config.mac_key.as_ref(),
                    max_record_bytes,
                ) {
                    let needs_recovery = !matches!(error, DurableIoError::RejectedBeforeWrite(_));
                    let error = object_io_durable(error);
                    if needs_recovery {
                        state.write_fence = Some(error.to_string());
                    }
                    return Err(error);
                }
                last_seq.store(seq, Ordering::SeqCst);
                state.apply_loaded_mutation(op)?;

                if config.checkpoint_after_ops > 0 {
                    let ops = ops_since_checkpoint
                        .load(Ordering::SeqCst)
                        .saturating_add(1);
                    ops_since_checkpoint.store(ops, Ordering::SeqCst);
                    if ops >= config.checkpoint_after_ops {
                        if let Err(error) = Self::checkpoint_state(
                            state,
                            &snapshot_path,
                            &wal_path,
                            seq,
                            config.mac_key.as_ref(),
                            MAX_SNAPSHOT_BYTES,
                        ) {
                            tracing::warn!(error = %error, "durable object checkpoint failed after WAL sync");
                        } else {
                            ops_since_checkpoint.store(0, Ordering::SeqCst);
                        }
                    }
                }
                Ok(Some(seq))
            },
        )
        .await
        .map_err(|error| object_io(format!("durable object mutation task failed: {error}")))?
    }

    fn require_writable(&self) -> Result<(), ObjectStoreError> {
        if self.access == DurableAccess::ReadOnly {
            return Err(ObjectStoreError::Io(
                "durable object store was opened read-only".to_owned(),
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl ObjectStore for DurableObjectStore {
    fn has_object_id_verifier(&self) -> bool {
        self.verifier.is_some()
    }

    async fn put(&self, object: StoredObject) -> Result<(), ObjectStoreError> {
        self.record_mutation(ObjectWalOp::Put(Box::new(object)), MAX_WAL_RECORD_BYTES)
            .await
    }

    async fn get(&self, id: &ObjectId) -> Result<StoredObject, ObjectStoreError> {
        self.state
            .lock()
            .await
            .objects
            .get(id)
            .cloned()
            .ok_or(ObjectStoreError::NotFound(*id))
    }

    async fn exists(&self, id: &ObjectId) -> bool {
        self.state.lock().await.objects.contains_key(id)
    }

    async fn delete(&self, id: &ObjectId) -> Result<(), ObjectStoreError> {
        self.record_mutation(ObjectWalOp::Delete { object_id: *id }, MAX_WAL_RECORD_BYTES)
            .await
    }

    fn gc_generation(&self) -> Option<u64> {
        Some(self.last_seq.load(Ordering::SeqCst))
    }

    async fn delete_for_gc(
        &self,
        id: &ObjectId,
        expected_generation: u64,
    ) -> Result<Option<u64>, ObjectStoreError> {
        let last_seq = Arc::clone(&self.last_seq);
        self.record_mutation_if(
            ObjectWalOp::Delete { object_id: *id },
            MAX_WAL_RECORD_BYTES,
            move |_| Ok(last_seq.load(Ordering::SeqCst) == expected_generation),
        )
        .await
    }

    async fn get_header(&self, id: &ObjectId) -> Result<fcp_core::ObjectHeader, ObjectStoreError> {
        self.state
            .lock()
            .await
            .objects
            .get(id)
            .map(|object| object.header.clone())
            .ok_or(ObjectStoreError::NotFound(*id))
    }

    async fn get_storage_meta(
        &self,
        id: &ObjectId,
    ) -> Result<fcp_core::StorageMeta, ObjectStoreError> {
        self.state
            .lock()
            .await
            .objects
            .get(id)
            .map(|object| object.storage.clone())
            .ok_or(ObjectStoreError::NotFound(*id))
    }

    async fn set_retention(
        &self,
        id: &ObjectId,
        retention: RetentionClass,
    ) -> Result<(), ObjectStoreError> {
        self.record_mutation(
            ObjectWalOp::SetRetention {
                object_id: *id,
                retention,
            },
            MAX_WAL_RECORD_BYTES,
        )
        .await
    }

    async fn ensure_retention(
        &self,
        id: &ObjectId,
        minimum: RetentionClass,
    ) -> Result<(), ObjectStoreError> {
        let object_id = *id;
        self.record_mutation_if(
            ObjectWalOp::SetRetention {
                object_id,
                retention: minimum,
            },
            MAX_WAL_RECORD_BYTES,
            move |state| {
                let object = state
                    .objects
                    .get(&object_id)
                    .ok_or(ObjectStoreError::NotFound(object_id))?;
                Ok(!retention_covers(object.storage.retention, minimum))
            },
        )
        .await
        .map(|_| ())
    }

    async fn list_zone(&self, zone_id: &ZoneId) -> Vec<ObjectId> {
        self.state
            .lock()
            .await
            .zone_index
            .get(zone_id)
            .cloned()
            .unwrap_or_default()
    }

    async fn list_zone_bounded(
        &self,
        zone_id: &ZoneId,
        max_objects: usize,
    ) -> Result<Vec<ObjectId>, ObjectStoreError> {
        let state = self.state.lock().await;
        let Some(objects) = state.zone_index.get(zone_id) else {
            return Ok(Vec::new());
        };
        if objects.len() > max_objects {
            return Err(ObjectStoreError::InvalidObject {
                reason: "zone object catalog exceeds its enumeration limit".to_owned(),
            });
        }
        Ok(objects.clone())
    }

    async fn storage_used(&self) -> u64 {
        self.state.lock().await.used_bytes
    }

    async fn storage_quota(&self) -> u64 {
        self.config.max_bytes
    }
}

impl DurableSymbolStore {
    /// Open or create a crash-safe durable symbol store with exclusive ownership.
    ///
    /// Other writable opens of the same directory fail until this store and
    /// any admitted disk work are dropped. Share one `Arc` within a process;
    /// use [`Self::open_read_only`] for independent observational access.
    ///
    /// # Errors
    /// Returns an error if exclusive ownership is unavailable or the
    /// snapshot/WAL cannot be read or synced.
    pub fn open(config: DurableSymbolStoreConfig) -> Result<Self, SymbolStoreError> {
        Self::open_with_access(config, DurableAccess::ReadWrite)
    }

    /// Read an existing symbol-store prefix without changing its files.
    ///
    /// An incomplete WAL tail is rejected without truncation. This fixed view
    /// may be older than concurrent writes; reopen to observe later state.
    /// Mutations and checkpoints are refused, including through `SymbolStore`.
    ///
    /// # Errors
    /// Returns an error for missing directories, invalid authenticated data,
    /// unreadable files, or inconsistent snapshot/WAL sequences.
    pub fn open_read_only(config: DurableSymbolStoreConfig) -> Result<Self, SymbolStoreError> {
        Self::open_with_access(config, DurableAccess::ReadOnly)
    }

    /// Read an observational view under one snapshot-plus-WAL input budget.
    ///
    /// The budget includes historical records already covered by a snapshot.
    /// Input is bounded before decoding, and a concurrently growing WAL cannot
    /// extend the captured view. Recovered symbols and their metadata must also
    /// fit `config.max_bytes`. No files are created, repaired or checkpointed.
    ///
    /// # Errors
    /// Returns observational-open errors, or an error for a zero input budget,
    /// excess encoded input, or recovered state exceeding the storage quota.
    pub fn open_read_only_bounded(
        config: DurableSymbolStoreConfig,
        max_recovery_bytes: u64,
    ) -> Result<Self, SymbolStoreError> {
        if max_recovery_bytes == 0 {
            return Err(symbol_io("read-only recovery byte budget must be nonzero"));
        }
        Self::open_with_recovery_budget(config, DurableAccess::ReadOnly, Some(max_recovery_bytes))
    }

    fn open_with_access(
        config: DurableSymbolStoreConfig,
        access: DurableAccess,
    ) -> Result<Self, SymbolStoreError> {
        Self::open_with_recovery_budget(config, access, None)
    }

    fn open_with_recovery_budget(
        config: DurableSymbolStoreConfig,
        access: DurableAccess,
        max_recovery_bytes: Option<u64>,
    ) -> Result<Self, SymbolStoreError> {
        let writer_lock = if access == DurableAccess::ReadWrite {
            fs::create_dir_all(&config.root_dir).map_err(symbol_io)?;
            sync_parent_dir(&config.root_dir).map_err(symbol_io)?;
            Some(
                acquire_writer_lock(&config.root_dir, SYMBOL_WRITER_LOCK_FILE, "symbol")
                    .map_err(symbol_io)?,
            )
        } else {
            require_store_directory(&config.root_dir).map_err(symbol_io)?;
            None
        };

        let snapshot_path = config.root_dir.join("symbols.snapshot.json");
        let wal_path = config.root_dir.join("symbols.wal.jsonl");
        let (mut state, last_seq) = load_durable_symbol_state(
            &snapshot_path,
            &wal_path,
            config.max_bytes,
            config.mac_key.as_ref(),
            config.allow_legacy_unauth,
            access,
            max_recovery_bytes,
        )?;
        #[allow(clippy::used_underscore_binding)]
        {
            state._writer_lock = writer_lock;
        }

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            config,
            write_guard: Arc::new(Mutex::new(())),
            last_seq: Arc::new(AtomicU64::new(last_seq)),
            ops_since_checkpoint: Arc::new(AtomicU64::new(0)),
            snapshot_path,
            wal_path,
            access,
        })
    }

    /// Force an immediate checkpoint and WAL compaction.
    ///
    /// # Errors
    /// Returns an error if the snapshot cannot be durably written or the WAL
    /// requires recovery after a failed append.
    pub async fn checkpoint(&self) -> Result<(), SymbolStoreError> {
        self.require_writable()?;
        let snapshot_path = self.snapshot_path.clone();
        let wal_path = self.wal_path.clone();
        let last_seq = Arc::clone(&self.last_seq);
        let ops_since_checkpoint = Arc::clone(&self.ops_since_checkpoint);
        let mac_key = self.config.mac_key;
        transaction::run(
            Arc::clone(&self.state),
            Arc::clone(&self.write_guard),
            move |state| {
                state.ensure_writable()?;
                let last_seq = last_seq.load(Ordering::SeqCst);
                Self::checkpoint_state(
                    state,
                    &snapshot_path,
                    &wal_path,
                    last_seq,
                    mac_key.as_ref(),
                    MAX_SNAPSHOT_BYTES,
                )?;
                ops_since_checkpoint.store(0, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .map_err(|error| symbol_io(format!("durable symbol checkpoint task failed: {error}")))?
    }

    fn checkpoint_state(
        state: &DurableSymbolState,
        snapshot_path: &Path,
        wal_path: &Path,
        last_seq: u64,
        mac_key: Option<&[u8; 32]>,
        max_snapshot_bytes: u64,
    ) -> Result<(), SymbolStoreError> {
        let snapshot = state.to_snapshot();
        write_snapshot(
            snapshot_path,
            last_seq,
            &snapshot,
            mac_key,
            max_snapshot_bytes,
        )
        .map_err(symbol_io_durable)?;
        clear_wal(wal_path).map_err(symbol_io)?;
        Ok(())
    }

    async fn record_mutation(
        &self,
        op: SymbolWalOp,
        max_record_bytes: usize,
    ) -> Result<(), SymbolStoreError> {
        self.require_writable()?;
        let config = self.config.clone();
        let snapshot_path = self.snapshot_path.clone();
        let wal_path = self.wal_path.clone();
        let last_seq = Arc::clone(&self.last_seq);
        let ops_since_checkpoint = Arc::clone(&self.ops_since_checkpoint);
        transaction::run(
            Arc::clone(&self.state),
            Arc::clone(&self.write_guard),
            move |state| {
                state.ensure_writable()?;
                state.validate_mutation(&op, config.max_bytes)?;
                // Refuse exhaustion before touching disk and publish only
                // after a synced append so failed writes cannot leave a gap.
                let seq = last_seq.load(Ordering::SeqCst).checked_add(1).ok_or_else(|| {
                    SymbolStoreError::Io("durable symbol WAL sequence is exhausted".to_owned())
                })?;
                if let Err(error) = append_wal_record(
                    &wal_path,
                    seq,
                    &op,
                    config.mac_key.as_ref(),
                    max_record_bytes,
                ) {
                    let needs_recovery = !matches!(error, DurableIoError::RejectedBeforeWrite(_));
                    let error = symbol_io_durable(error);
                    if needs_recovery {
                        state.write_fence = Some(error.to_string());
                    }
                    return Err(error);
                }
                last_seq.store(seq, Ordering::SeqCst);
                state.apply_loaded_mutation(op)?;

                if config.checkpoint_after_ops > 0 {
                    let ops = ops_since_checkpoint
                        .load(Ordering::SeqCst)
                        .saturating_add(1);
                    ops_since_checkpoint.store(ops, Ordering::SeqCst);
                    if ops >= config.checkpoint_after_ops {
                        if let Err(error) = Self::checkpoint_state(
                            state,
                            &snapshot_path,
                            &wal_path,
                            seq,
                            config.mac_key.as_ref(),
                            MAX_SNAPSHOT_BYTES,
                        ) {
                            tracing::warn!(error = %error, "durable symbol checkpoint failed after WAL sync");
                        } else {
                            ops_since_checkpoint.store(0, Ordering::SeqCst);
                        }
                    }
                }
                Ok(())
            },
        )
        .await
        .map_err(|error| symbol_io(format!("durable symbol mutation task failed: {error}")))?
    }

    fn require_writable(&self) -> Result<(), SymbolStoreError> {
        if self.access == DurableAccess::ReadOnly {
            return Err(SymbolStoreError::Io(
                "durable symbol store was opened read-only".to_owned(),
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl SymbolStore for DurableSymbolStore {
    async fn put_symbol(&self, symbol: StoredSymbol) -> Result<(), SymbolStoreError> {
        self.record_mutation(
            SymbolWalOp::PutSymbol(PersistentStoredSymbol {
                meta: symbol.meta,
                data: symbol.data.to_vec(),
            }),
            MAX_WAL_RECORD_BYTES,
        )
        .await
    }

    async fn put_object_meta(&self, meta: ObjectSymbolMeta) -> Result<(), SymbolStoreError> {
        self.record_mutation(SymbolWalOp::PutObjectMeta(meta), MAX_WAL_RECORD_BYTES)
            .await
    }

    async fn get_symbol(
        &self,
        object_id: &ObjectId,
        esi: u32,
    ) -> Result<StoredSymbol, SymbolStoreError> {
        let mut state = self.state.lock().await;
        if !state.scrub_object_if_present(object_id) {
            return Err(SymbolStoreError::ObjectNotFound(*object_id));
        }
        let symbol = state
            .objects
            .get(object_id)
            .and_then(|object| object.symbols.get(&esi))
            .cloned();
        drop(state);

        symbol.ok_or(SymbolStoreError::NotFound {
            object_id: *object_id,
            esi,
        })
    }

    async fn get_object_meta(
        &self,
        object_id: &ObjectId,
    ) -> Result<ObjectSymbolMeta, SymbolStoreError> {
        self.state
            .lock()
            .await
            .objects
            .get(object_id)
            .map(|object| object.meta.clone())
            .ok_or_else(|| SymbolStoreError::ObjectNotFound(*object_id))
    }

    async fn get_all_symbols(&self, object_id: &ObjectId) -> Vec<StoredSymbol> {
        let mut state = self.state.lock().await;
        if !state.scrub_object_if_present(object_id) {
            return Vec::new();
        }
        let mut symbols: Vec<_> = state
            .objects
            .get(object_id)
            .map(|object| object.symbols.values().cloned().collect())
            .unwrap_or_default();
        drop(state);

        symbols.sort_unstable_by_key(|symbol| symbol.meta.esi);
        symbols
    }

    async fn select_symbol_esis(
        &self,
        object_id: &ObjectId,
        hints: &[u32],
        already_sent: &HashSet<u32>,
        limit: u32,
    ) -> SymbolSelection {
        let mut state = self.state.lock().await;
        if !state.scrub_object_if_present(object_id) {
            return SymbolSelection::default();
        }
        let object = &state.objects[object_id];
        SymbolSelection::from_available(object.symbols.keys().copied(), hints, already_sent, limit)
    }

    async fn symbol_count(&self, object_id: &ObjectId) -> u32 {
        let mut state = self.state.lock().await;
        if !state.scrub_object_if_present(object_id) {
            return 0;
        }
        let count = state.objects.get(object_id).map_or(0, |object| {
            u32::try_from(object.symbols.len()).unwrap_or(u32::MAX)
        });
        drop(state);

        count
    }

    async fn delete_object(&self, object_id: &ObjectId) -> Result<(), SymbolStoreError> {
        self.record_mutation(
            SymbolWalOp::DeleteObject {
                object_id: *object_id,
            },
            MAX_WAL_RECORD_BYTES,
        )
        .await
    }

    async fn delete_symbol(&self, object_id: &ObjectId, esi: u32) -> Result<(), SymbolStoreError> {
        self.record_mutation(
            SymbolWalOp::DeleteSymbol {
                object_id: *object_id,
                esi,
            },
            MAX_WAL_RECORD_BYTES,
        )
        .await
    }

    async fn get_distribution(&self, object_id: &ObjectId) -> Option<SymbolDistribution> {
        let mut state = self.state.lock().await;
        if !state.scrub_object_if_present(object_id) {
            return None;
        }
        let object = state.objects.get(object_id)?;

        let mut distribution = SymbolDistribution::new(object.meta.source_symbols);
        for symbol in object.symbols.values() {
            let node_id = symbol.meta.source_node.unwrap_or(self.config.local_node_id);
            #[allow(clippy::cast_possible_truncation)]
            let size = symbol.data.len() as u64;
            distribution.add_symbol(node_id, size);
        }
        drop(state);

        Some(distribution)
    }

    async fn list_zone(&self, zone_id: &ZoneId) -> Vec<ObjectId> {
        self.state
            .lock()
            .await
            .objects
            .values()
            .filter(|object| &object.meta.zone_id == zone_id)
            .map(|object| object.meta.object_id)
            .collect()
    }

    async fn storage_used(&self) -> u64 {
        self.state.lock().await.used_bytes
    }

    async fn storage_quota(&self) -> u64 {
        self.config.max_bytes
    }

    async fn can_reconstruct(&self, object_id: &ObjectId) -> bool {
        let mut state = self.state.lock().await;
        if !state.scrub_object_if_present(object_id) {
            return false;
        }
        let Some(object) = state.objects.get(object_id) else {
            return false;
        };
        let reconstructable = DurableSymbolState::has_required_symbols(
            object.symbols.len(),
            object.meta.source_symbols,
        );
        drop(state);

        reconstructable
    }

    async fn can_reconstruct_with_policy(
        &self,
        object_id: &ObjectId,
        policy: &ObjectPlacementPolicy,
    ) -> bool {
        if let Some(distribution) = self.get_distribution(object_id).await {
            let eval =
                crate::coverage::CoverageEvaluation::from_distribution(*object_id, &distribution);
            eval.meets_diversity_for_reconstruction(policy)
        } else {
            false
        }
    }
}

fn require_store_directory(root: &Path) -> Result<(), String> {
    let metadata = fs::metadata(root)
        .map_err(|error| format!("read store directory {}: {error}", root.display()))?;
    if !metadata.is_dir() {
        return Err(format!("store path {} is not a directory", root.display()));
    }
    Ok(())
}

fn acquire_writer_lock(root: &Path, lock_file: &str, kind: &str) -> Result<File, String> {
    let path = root.join(lock_file);
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let (file, created) = match options.open(&path) {
        Ok(file) => (file, true),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Err(format!("{kind}-store writer lock must be a regular file"));
            }
            (
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)
                    .map_err(|error| error.to_string())?,
                false,
            )
        }
        Err(error) => return Err(error.to_string()),
    };
    let opened = file.metadata().map_err(|error| error.to_string())?;
    if !opened.is_file() {
        return Err(format!("{kind}-store writer lock must be a regular file"));
    }
    file.try_lock().map_err(|error| {
        format!(
            "exclusive {kind}-store ownership unavailable for {}: {error}",
            root.display()
        )
    })?;
    validate_locked_path(&path, &opened, kind)?;
    if created {
        file.sync_all().map_err(|error| error.to_string())?;
        sync_parent_dir(&path).map_err(|error| error.to_string())?;
    }
    Ok(file)
}

fn acquire_object_observer_lock(root: &Path) -> Result<File, String> {
    let path = root.join(OBJECT_WRITER_LOCK_FILE);
    let named = fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
    if !named.is_file() {
        return Err("object-store writer lock must be an existing regular file".to_owned());
    }
    let file = File::open(&path).map_err(|error| error.to_string())?;
    let opened = file.metadata().map_err(|error| error.to_string())?;
    file.try_lock_shared()
        .map_err(|error| format!("could not exclude the active object-store writer: {error}"))?;
    validate_locked_path(&path, &opened, "object")?;
    Ok(file)
}

fn validate_locked_path(path: &Path, opened: &fs::Metadata, kind: &str) -> Result<(), String> {
    let named = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !opened.is_file() || !named.is_file() {
        return Err(format!("{kind}-store writer lock path changed during open"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != named.dev() || opened.ino() != named.ino() {
            return Err(format!("{kind}-store writer lock was replaced during open"));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn load_durable_object_state(
    snapshot_path: &Path,
    wal_path: &Path,
    verifier: Option<&dyn ObjectIdVerifier>,
    mac_key: Option<&[u8; 32]>,
    allow_legacy_unauth: bool,
    access: DurableAccess,
    mut remaining_recovery_bytes: Option<u64>,
    max_live_bytes: u64,
) -> Result<(DurableObjectState, u64), ObjectStoreError> {
    let wal = WalView::capture(wal_path).map_err(object_io_durable)?;
    let (mut state, last_snapshot_seq) = match read_snapshot::<ObjectSnapshot>(
        snapshot_path,
        mac_key,
        allow_legacy_unauth,
        MAX_SNAPSHOT_BYTES,
        &mut remaining_recovery_bytes,
    )
    .map_err(object_io_durable)?
    {
        Some((snapshot, seq)) => (
            DurableObjectState::from_snapshot(snapshot, verifier, max_live_bytes)?,
            seq,
        ),
        None => (DurableObjectState::default(), 0),
    };

    let mut last_seq = last_snapshot_seq;
    replay_wal_records::<ObjectWalOp, ObjectStoreError>(
        wal,
        last_snapshot_seq,
        mac_key,
        allow_legacy_unauth,
        access,
        MAX_WAL_RECORD_BYTES,
        &mut remaining_recovery_bytes,
        |record| {
            // Keep the recovered state private until the entire WAL passes
            // validation. The record is consumed before the next is decoded.
            // Verify content IDs before duplicate/structural checks so forged
            // objects cannot hide behind a weaker AlreadyExists error.
            if let (Some(verifier), ObjectWalOp::Put(object)) = (verifier, &record.op) {
                verifier.verify(object)?;
            }
            state.validate_mutation(&record.op, max_live_bytes)?;
            state.apply_loaded_mutation(record.op)?;
            last_seq = record.seq;
            Ok(())
        },
    )
    .map_err(|error| error.into_store_error(object_io_durable))?;

    Ok((state, last_seq))
}

fn load_durable_symbol_state(
    snapshot_path: &Path,
    wal_path: &Path,
    max_bytes: u64,
    mac_key: Option<&[u8; 32]>,
    allow_legacy_unauth: bool,
    access: DurableAccess,
    mut remaining_recovery_bytes: Option<u64>,
) -> Result<(DurableSymbolState, u64), SymbolStoreError> {
    let wal = WalView::capture(wal_path).map_err(symbol_io_durable)?;
    let (mut state, last_snapshot_seq) = match read_snapshot::<SymbolSnapshot>(
        snapshot_path,
        mac_key,
        allow_legacy_unauth,
        MAX_SNAPSHOT_BYTES,
        &mut remaining_recovery_bytes,
    )
    .map_err(symbol_io_durable)?
    {
        Some((snapshot, seq)) => (DurableSymbolState::from_snapshot(snapshot, max_bytes)?, seq),
        None => (DurableSymbolState::default(), 0),
    };

    let mut last_seq = last_snapshot_seq;
    replay_wal_records::<SymbolWalOp, SymbolStoreError>(
        wal,
        last_snapshot_seq,
        mac_key,
        allow_legacy_unauth,
        access,
        MAX_WAL_RECORD_BYTES,
        &mut remaining_recovery_bytes,
        |record| {
            // Authentication does not establish semantic validity: metadata,
            // symbol sizes, zones and conflicting bytes still need checking.
            state.validate_mutation(&record.op, max_bytes)?;
            state.apply_loaded_mutation(record.op)?;
            last_seq = record.seq;
            Ok(())
        },
    )
    .map_err(|error| error.into_store_error(symbol_io_durable))?;

    Ok((state, last_seq))
}

/// Bounded analogue of `BufRead::read_until` for the WAL recovery loop.
///
/// Reads bytes from `reader` into `buf` until `delim` is encountered
/// OR `max_bytes` would be exceeded. Returns `(bytes_read, hit_cap)`:
/// - `(n, false)` — record terminated naturally with `delim` (or EOF
///   before `delim` for `n > 0` — caller treats the missing delimiter as
///   an incomplete final append, even when the payload parses as valid JSON)
/// - `(n, true)` — `max_bytes` was reached without seeing `delim`;
///   caller must stop scanning and apply its oversized-record policy
/// - `(0, false)` — clean EOF, no more records
fn read_until_bounded<R: BufRead>(
    reader: &mut R,
    delim: u8,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<(usize, bool)> {
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok((total, false));
        }
        let available_len = available.len();
        let remaining = max_bytes.saturating_sub(total);
        if remaining == 0 {
            return Ok((total, true));
        }
        let scan_len = available_len.min(remaining);
        if let Some(pos) = available[..scan_len].iter().position(|&b| b == delim) {
            let take = pos + 1;
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            total = total.saturating_add(take);
            return Ok((total, false));
        }
        buf.extend_from_slice(&available[..scan_len]);
        reader.consume(scan_len);
        total = total.saturating_add(scan_len);
        if scan_len < available_len {
            // We exhausted the cap before the buffered window, but the
            // delimiter wasn't found in the inspected prefix. Signal cap.
            return Ok((total, true));
        }
    }
}

/// Internal IO error type for the durable WAL/snapshot layer.
///
/// Distinguishes a tampering signal (`TamperedAuditEnvelope`-shaped)
/// from a generic IO error so the surrounding store-error mappers
/// can preserve the typed `TamperedAuditEnvelope` variant
/// (bead flywheel_connectors-dgbtx).
#[derive(Debug)]
enum DurableIoError {
    Tampered {
        path: String,
        reason: String,
    },
    /// Serialization was refused before any file was opened for writing.
    /// Unlike an uncertain append, this cannot leave a partial WAL tail.
    RejectedBeforeWrite(String),
    Other(String),
}

impl From<String> for DurableIoError {
    fn from(value: String) -> Self {
        Self::Other(value)
    }
}

/// Preserve store-specific semantic failures while streaming authenticated WAL
/// records. In particular, a rejected mutation must not trigger tail repair.
#[derive(Debug)]
enum WalReplayError<E> {
    Io(DurableIoError),
    Apply(E),
}

impl<E> From<DurableIoError> for WalReplayError<E> {
    fn from(error: DurableIoError) -> Self {
        Self::Io(error)
    }
}

impl<E> From<String> for WalReplayError<E> {
    fn from(error: String) -> Self {
        Self::Io(DurableIoError::Other(error))
    }
}

impl<E> WalReplayError<E> {
    fn into_store_error(self, map_io: impl FnOnce(DurableIoError) -> E) -> E {
        match self {
            Self::Io(error) => map_io(error),
            Self::Apply(error) => error,
        }
    }
}

#[allow(clippy::needless_pass_by_value)]
fn object_io_durable(error: DurableIoError) -> ObjectStoreError {
    match error {
        DurableIoError::Tampered { path, reason } => {
            ObjectStoreError::TamperedAuditEnvelope { path, reason }
        }
        DurableIoError::RejectedBeforeWrite(s) | DurableIoError::Other(s) => {
            ObjectStoreError::Io(s)
        }
    }
}

#[allow(clippy::needless_pass_by_value)]
fn symbol_io_durable(error: DurableIoError) -> SymbolStoreError {
    match error {
        DurableIoError::Tampered { path, reason } => {
            SymbolStoreError::TamperedAuditEnvelope { path, reason }
        }
        DurableIoError::RejectedBeforeWrite(s) | DurableIoError::Other(s) => {
            SymbolStoreError::Io(s)
        }
    }
}

fn read_snapshot<T>(
    path: &Path,
    mac_key: Option<&[u8; 32]>,
    allow_legacy_unauth: bool,
    max_snapshot_bytes: u64,
    remaining_recovery_bytes: &mut Option<u64>,
) -> Result<Option<(T, u64)>, DurableIoError>
where
    T: Serialize + DeserializeOwned,
{
    let max_snapshot_bytes = remaining_recovery_bytes.map_or(max_snapshot_bytes, |remaining| {
        remaining.min(max_snapshot_bytes)
    });
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("open snapshot {}: {error}", path.display()).into()),
    };

    // Reject snapshot files larger than the writer's limit before
    // allocating to avoid OOM on a corrupted or adversarial file.
    let metadata = file
        .metadata()
        .map_err(|error| format!("stat snapshot {}: {error}", path.display()))?;
    if metadata.len() > max_snapshot_bytes {
        return Err(DurableIoError::Other(format!(
            "snapshot {} exceeds {} bytes (got {})",
            path.display(),
            max_snapshot_bytes,
            metadata.len()
        )));
    }

    // Read the opened inode, not a second path lookup that may observe a
    // concurrent checkpoint replacement. Bound the actual read as well as the
    // metadata check so concurrent growth cannot bypass the allocation limit.
    // Deserialize from the bounded file into recovery state. Keeping a second
    // copy of the entire JSON envelope can exceed memory even for a store
    // whose decoded contents comfortably fit its configured quota.
    let input_limit = max_snapshot_bytes.saturating_add(1);
    let mut input = BufReader::new(file.take(input_limit));
    let decoded = serde_json::from_reader(&mut input);
    let bytes_read = input_limit - input.get_ref().limit();
    if bytes_read > max_snapshot_bytes {
        return Err(DurableIoError::Other(format!(
            "snapshot {} grew beyond {} bytes",
            path.display(),
            max_snapshot_bytes
        )));
    }
    if let Some(remaining) = remaining_recovery_bytes {
        *remaining -= bytes_read;
    }
    let envelope: SnapshotEnvelope<T> =
        decoded.map_err(|error| format!("read or parse snapshot {}: {error}", path.display()))?;

    match envelope.version {
        v if v == SNAPSHOT_VERSION_V2 => {
            // V2 envelope. Authenticate via keyed MAC. A V2 envelope
            // without an installed `mac_key` cannot be verified — fail
            // closed with TamperedAuditEnvelope rather than silently
            // accept an unverifiable record.
            let Some(key) = mac_key else {
                return Err(DurableIoError::Tampered {
                    path: path.display().to_string(),
                    reason: "snapshot has V2 envelope but no mac_key configured".to_owned(),
                });
            };
            let expected = keyed_mac_json(
                key,
                &(envelope.version, envelope.last_seq, &envelope.payload),
            )
            .map_err(|error| format!("compute snapshot mac {}: {error}", path.display()))?;
            if !macs_equal(&expected, &envelope.checksum) {
                return Err(DurableIoError::Tampered {
                    path: path.display().to_string(),
                    reason: "snapshot V2 keyed MAC mismatch".to_owned(),
                });
            }
            Ok(Some((envelope.payload, envelope.last_seq)))
        }
        v if v == SNAPSHOT_VERSION_V1 => {
            // V1 unkeyed envelope. Reject when a `mac_key` is installed
            // unless `allow_legacy_unauth` is set — otherwise an
            // attacker who can write to the directory could downgrade
            // a V2 envelope to a forged V1 with a recomputed checksum.
            if mac_key.is_some() && !allow_legacy_unauth {
                return Err(DurableIoError::Tampered {
                    path: path.display().to_string(),
                    reason: "snapshot V1 unkeyed envelope present with mac_key set \
                             and allow_legacy_unauth=false"
                        .to_owned(),
                });
            }
            let expected = checksum_json(&(envelope.version, envelope.last_seq, &envelope.payload))
                .map_err(|error| format!("checksum snapshot {}: {error}", path.display()))?;
            if expected != envelope.checksum {
                return Err(DurableIoError::Tampered {
                    path: path.display().to_string(),
                    reason: "snapshot V1 checksum mismatch".to_owned(),
                });
            }
            Ok(Some((envelope.payload, envelope.last_seq)))
        }
        other => Err(DurableIoError::Other(format!(
            "unsupported snapshot version {other} for {}",
            path.display()
        ))),
    }
}

/// Complete invalid records are corruption, not evidence of an interrupted
/// append. Preserve them for recovery rather than erase later acknowledged
/// writes. Authenticated stores retain the stronger typed tampering diagnosis.
fn invalid_wal_record(path: &Path, authenticated: bool, reason: String) -> DurableIoError {
    if authenticated {
        DurableIoError::Tampered {
            path: path.display().to_string(),
            reason,
        }
    } else {
        DurableIoError::Other(format!("corrupt wal {}: {reason}", path.display()))
    }
}

/// Pin the inode and the length of the WAL before opening the snapshot.
/// A checkpoint publishes its snapshot before truncating the WAL. Capturing
/// them in the opposite order can pair an old snapshot with an empty WAL
/// and omit writes acknowledged before recovery began.
struct WalView<'a> {
    path: &'a Path,
    file: Option<(File, u64)>,
}

impl<'a> WalView<'a> {
    fn capture(path: &'a Path) -> Result<Self, DurableIoError> {
        let file = match File::open(path) {
            Ok(file) => {
                let len = file.metadata()
                    .map_err(|error| format!("stat wal {}: {error}", path.display()))?
                    .len();
                Some((file, len))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(format!("open wal {}: {error}", path.display()).into()),
        };
        Ok(Self { path, file })
    }
}

/// Authenticate and apply records in order without retaining the whole WAL.
/// The callback must only change unpublished recovery state: a later invalid
/// record makes the entire open fail. Repair happens only after all complete
/// records have passed both envelope and semantic validation.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn replay_wal_records<T, E>(
    wal: WalView<'_>,
    min_seq: u64,
    mac_key: Option<&[u8; 32]>,
    allow_legacy_unauth: bool,
    access: DurableAccess,
    max_record_bytes: usize,
    remaining_recovery_bytes: &mut Option<u64>,
    mut apply: impl FnMut(WalEnvelope<T>) -> Result<(), E>,
) -> Result<(), WalReplayError<E>>
where
    T: Serialize + DeserializeOwned,
{
    let path = wal.path;
    let Some((file, observed_len)) = wal.file else {
        return Ok(());
    };
    if let Some(remaining) = remaining_recovery_bytes {
        *remaining = remaining.checked_sub(observed_len).ok_or_else(|| {
            DurableIoError::Other(format!(
                "wal {} exceeds remaining recovery byte budget of {} bytes (got {observed_len})",
                path.display(),
                remaining
            ))
        })?;
    }
    // A live writer may keep appending. Observe at most this opened file's
    // captured length rather than chasing an unbounded moving EOF.
    let mut reader = BufReader::new(file.take(observed_len));
    let mut raw = Vec::new();
    let mut valid_prefix_len = 0_u64;
    let mut last_seq_in_file = 0_u64;
    let mut expected_next_seq = min_seq.saturating_add(1);
    let mut truncated = false;

    loop {
        raw.clear();
        let (bytes_read, hit_cap) =
            read_until_bounded(&mut reader, b'\n', &mut raw, max_record_bytes)
                .map_err(|error| format!("read wal {}: {error}", path.display()))?;
        // At EOF the limited reader must have delivered the full captured
        // extent. A shorter file is a checkpoint race, not a torn append.
        if !hit_cap && raw.last() != Some(&b'\n') && reader.get_ref().limit() != 0 {
            return Err(format!(
                "wal {} shortened during recovery; reopen to observe the new checkpoint",
                path.display()
            ).into());
        }
        if bytes_read == 0 {
            break;
        }
        if hit_cap {
            // A bounded reader cannot establish that the remaining bytes are
            // an incomplete final append. Truncation here could erase later
            // acknowledged records, with or without a configured MAC key.
            let authentication = if mac_key.is_some() {
                "authenticated "
            } else {
                ""
            };
            return Err(invalid_wal_record(
                path,
                mac_key.is_some(),
                format!(
                    "{authentication}wal record at byte {valid_prefix_len} exceeds {max_record_bytes} bytes"
                ),
            )
            .into());
        }
        if raw.last() != Some(&b'\n') {
            // Only an unterminated EOF suffix is a recoverable interrupted
            // append. Complete invalid records must remain on disk for
            // diagnosis instead of silently rolling back
            // every acknowledged operation that follows them.
            truncated = true;
            break;
        }

        let Ok(envelope) = serde_json::from_slice::<WalEnvelope<T>>(&raw) else {
            let authentication = if mac_key.is_some() {
                "authenticated "
            } else {
                ""
            };
            return Err(invalid_wal_record(
                path,
                mac_key.is_some(),
                format!("malformed {authentication}wal record at byte {valid_prefix_len}"),
            )
            .into());
        };

        // Version-aware authentication. Mismatches (V1 with mac_key
        // set + legacy not allowed; V2 without mac_key; bad MAC; bad
        // checksum) fail closed rather than silently truncating. A complete
        // corrupt record cannot be distinguished from damage to acknowledged
        // history. Authenticated failures retain their typed tampering signal.
        let auth_result: Result<(), DurableIoError> = match envelope.version {
            v if v == WAL_VERSION_V2 => match mac_key {
                Some(key) => {
                    let expected =
                        keyed_mac_json(key, &(envelope.version, envelope.seq, &envelope.op))
                            .map_err(|error| {
                                format!("compute wal mac {}: {error}", path.display())
                            })?;
                    if macs_equal(&expected, &envelope.checksum) {
                        Ok(())
                    } else {
                        Err(DurableIoError::Tampered {
                            path: path.display().to_string(),
                            reason: format!("wal V2 keyed MAC mismatch at seq {}", envelope.seq),
                        })
                    }
                }
                None => Err(DurableIoError::Tampered {
                    path: path.display().to_string(),
                    reason: format!(
                        "wal V2 envelope at seq {} but no mac_key configured",
                        envelope.seq
                    ),
                }),
            },
            v if v == WAL_VERSION_V1 => {
                if mac_key.is_some() && !allow_legacy_unauth {
                    Err(DurableIoError::Tampered {
                        path: path.display().to_string(),
                        reason: format!(
                            "wal V1 unkeyed envelope at seq {} with mac_key set \
                             and allow_legacy_unauth=false",
                            envelope.seq
                        ),
                    })
                } else {
                    let expected =
                        checksum_json(&(envelope.version, envelope.seq, &envelope.op))
                            .map_err(|error| format!("checksum wal {}: {error}", path.display()))?;
                    if expected == envelope.checksum {
                        Ok(())
                    } else {
                        Err(invalid_wal_record(
                            path,
                            mac_key.is_some(),
                            format!("wal V1 checksum mismatch at seq {}", envelope.seq),
                        ))
                    }
                }
            }
            _ => Err(invalid_wal_record(
                path,
                mac_key.is_some(),
                format!(
                    "wal unknown envelope version {} at seq {}",
                    envelope.version, envelope.seq
                ),
            )),
        };
        auth_result?;

        if envelope.seq <= last_seq_in_file {
            return Err(invalid_wal_record(
                path,
                mac_key.is_some(),
                format!(
                    "wal seq regression: {} <= last seen {}",
                    envelope.seq, last_seq_in_file
                ),
            )
            .into());
        }

        last_seq_in_file = envelope.seq;
        valid_prefix_len = valid_prefix_len.saturating_add(bytes_read as u64);

        if envelope.seq > min_seq {
            if envelope.seq != expected_next_seq {
                return Err(DurableIoError::Other(format!(
                    "wal sequence gap in {}: expected {}, found {}",
                    path.display(),
                    expected_next_seq,
                    envelope.seq
                ))
                .into());
            }
            apply(envelope).map_err(WalReplayError::Apply)?;
            expected_next_seq = expected_next_seq.saturating_add(1);
        }
    }

    if truncated {
        if access == DurableAccess::ReadOnly {
            return Err(DurableIoError::Other(format!(
                "read-only WAL view has an incomplete or invalid tail at {} byte {}; retry after the writer completes or recovers",
                path.display(),
                valid_prefix_len
            )).into());
        }
        let file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|error| format!("open wal for truncation {}: {error}", path.display()))?;
        file.set_len(valid_prefix_len)
            .map_err(|error| format!("truncate wal {}: {error}", path.display()))?;
        file.sync_all()
            .map_err(|error| format!("sync truncated wal {}: {error}", path.display()))?;
        sync_parent_dir(path)
            .map_err(|error| format!("sync wal dir {}: {error}", path.display()))?;
    }

    Ok(())
}

fn append_wal_record<T>(
    path: &Path,
    seq: u64,
    op: &T,
    mac_key: Option<&[u8; 32]>,
    max_record_bytes: usize,
) -> Result<(), DurableIoError>
where
    T: Serialize,
{
    let version = if mac_key.is_some() {
        WAL_VERSION_V2
    } else {
        WAL_VERSION_V1
    };
    let checksum = hash_json_bounded(mac_key, &(version, seq, op), max_record_bytes as u64)
        .map_err(|error| {
            DurableIoError::RejectedBeforeWrite(format!(
                "serialize wal checksum {}: {error}",
                path.display()
            ))
        })?;
    let envelope = WalEnvelope {
        version,
        seq,
        checksum,
        op,
    };
    // A record that recovery would reject must never enter the WAL. Include
    // the delimiter in the budget, and finish serialization before append IO.
    let mut encoded = BoundedWriter::new(Vec::new(), max_record_bytes as u64);
    serde_json::to_writer(&mut encoded, &envelope).map_err(|error| {
        DurableIoError::RejectedBeforeWrite(format!("serialize wal {}: {error}", path.display()))
    })?;
    encoded.write_all(b"\n").map_err(|error| {
        DurableIoError::RejectedBeforeWrite(format!(
            "terminate wal record {}: {error}",
            path.display()
        ))
    })?;

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| format!("open wal {}: {error}", path.display()))?;
    file.write_all(&encoded.inner)
        .map_err(|error| format!("write wal {}: {error}", path.display()))?;
    file.sync_all()
        .map_err(|error| format!("sync wal {}: {error}", path.display()))?;
    sync_parent_dir(path).map_err(|error| format!("sync wal dir {}: {error}", path.display()))?;
    Ok(())
}

fn write_snapshot<T>(
    path: &Path,
    last_seq: u64,
    payload: &T,
    mac_key: Option<&[u8; 32]>,
    max_snapshot_bytes: u64,
) -> Result<(), DurableIoError>
where
    T: Serialize,
{
    let version = if mac_key.is_some() {
        SNAPSHOT_VERSION_V2
    } else {
        SNAPSHOT_VERSION_V1
    };
    let checksum = hash_json_bounded(mac_key, &(version, last_seq, payload), max_snapshot_bytes)
        .map_err(|error| {
            DurableIoError::RejectedBeforeWrite(format!(
                "serialize snapshot checksum {}: {error}",
                path.display()
            ))
        })?;
    let envelope = SnapshotEnvelope {
        version,
        last_seq,
        checksum,
        payload,
    };
    // Check the complete envelope, not only its authenticated payload, before
    // creating a temp file. Oversized checkpoints leave the readable snapshot
    // and WAL untouched and do not accumulate multi-gigabyte orphan files.
    serde_json::to_writer(
        BoundedWriter::new(std::io::sink(), max_snapshot_bytes),
        &envelope,
    )
    .map_err(|error| {
        DurableIoError::RejectedBeforeWrite(format!(
            "serialize snapshot {}: {error}",
            path.display()
        ))
    })?;

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("invalid snapshot path {}", path.display()))?;
    let temp_file_name = format!("{file_name}.tmp.{}.{}", std::process::id(), last_seq);
    let (temp_path, mut file) =
        open_unique_snapshot_temp_file(path, &temp_file_name).map_err(DurableIoError::Other)?;
    {
        // Stream the borrowed snapshot rather than cloning its full payload
        // and allocating another complete JSON representation in memory.
        let mut encoded = BoundedWriter::new(BufWriter::new(&mut file), max_snapshot_bytes);
        serde_json::to_writer(&mut encoded, &envelope)
            .map_err(|error| format!("write temp snapshot {}: {error}", temp_path.display()))?;
        encoded
            .flush()
            .map_err(|error| format!("flush temp snapshot {}: {error}", temp_path.display()))?;
    }
    file.sync_all()
        .map_err(|error| format!("sync temp snapshot {}: {error}", temp_path.display()))?;
    drop(file);

    fs::rename(&temp_path, path).map_err(|error| {
        format!(
            "rename snapshot {} -> {}: {error}",
            temp_path.display(),
            path.display()
        )
    })?;
    sync_parent_dir(path)
        .map_err(|error| format!("sync snapshot dir {}: {error}", path.display()))?;
    Ok(())
}

fn open_unique_snapshot_temp_file(path: &Path, base_name: &str) -> Result<(PathBuf, File), String> {
    const MAX_TEMP_FILE_RETRIES: u32 = 32;

    for suffix in 0..=MAX_TEMP_FILE_RETRIES {
        let candidate = if suffix == 0 {
            path.with_file_name(base_name)
        } else {
            path.with_file_name(format!("{base_name}.{suffix}"))
        };

        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(format!(
                    "create temp snapshot {}: {error}",
                    candidate.display()
                ));
            }
        }
    }

    Err(format!(
        "create temp snapshot {}: exhausted unique-name retries for {base_name}",
        path.display()
    ))
}

fn clear_wal(path: &Path) -> Result<(), String> {
    let file =
        File::create(path).map_err(|error| format!("truncate wal {}: {error}", path.display()))?;
    file.sync_all()
        .map_err(|error| format!("sync cleared wal {}: {error}", path.display()))?;
    sync_parent_dir(path).map_err(|error| format!("sync wal dir {}: {error}", path.display()))?;
    Ok(())
}

/// Stop serialization before the next write would cross the recovery limit.
/// Used for hashing, pre-publication size checks, and the actual encoded bytes.
struct BoundedWriter<W> {
    inner: W,
    max_bytes: u64,
    written: u64,
}

impl<W> BoundedWriter<W> {
    const fn new(inner: W, max_bytes: u64) -> Self {
        Self {
            inner,
            max_bytes,
            written: 0,
        }
    }
}

impl<W: Write> Write for BoundedWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.max_bytes.saturating_sub(self.written) {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "serialized durable envelope exceeds {} bytes",
                    self.max_bytes
                ),
            ));
        }
        let written = self.inner.write(bytes)?;
        self.written += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

struct JsonHashWriter(blake3::Hasher);

impl Write for JsonHashWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn hash_json_bounded<T: Serialize>(
    mac_key: Option<&[u8; 32]>,
    value: &T,
    max_bytes: u64,
) -> Result<[u8; 32], serde_json::Error> {
    let hasher = mac_key.map_or_else(blake3::Hasher::new, blake3::Hasher::new_keyed);
    let mut encoded = BoundedWriter::new(JsonHashWriter(hasher), max_bytes);
    serde_json::to_writer(&mut encoded, value)?;
    Ok(*encoded.inner.0.finalize().as_bytes())
}

fn checksum_json<T: Serialize>(value: &T) -> Result<[u8; 32], serde_json::Error> {
    hash_json_bounded(None, value, u64::MAX)
}

/// Compute a keyed BLAKE3 MAC over the JSON serialization of `value`
/// using `mac_key` as the secret. This is the V2 envelope authenticator
/// for `(version, seq, op)` (WAL) and `(version, last_seq, payload)`
/// (snapshot) tuples. BLAKE3's keyed mode is a PRF with the same
/// security properties as HMAC-SHA256 (32-byte key, 32-byte tag,
/// pseudo-random under the standard model) but is the workspace's
/// existing primitive — no new dependency required.
///
/// Bead: flywheel_connectors-dgbtx.
fn keyed_mac_json<T: Serialize>(
    mac_key: &[u8; 32],
    value: &T,
) -> Result<[u8; 32], serde_json::Error> {
    hash_json_bounded(Some(mac_key), value, u64::MAX)
}

/// Constant-time MAC comparison. Prevents an attacker who can observe
/// timing on the verification path from learning the MAC byte-by-byte.
fn macs_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(not(windows))]
fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    File::open(parent)?.sync_all()
}

#[cfg(windows)]
fn sync_parent_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[allow(clippy::needless_pass_by_value)]
fn object_io(error: impl ToString) -> ObjectStoreError {
    ObjectStoreError::Io(error.to_string())
}

#[allow(clippy::needless_pass_by_value)]
fn symbol_io(error: impl ToString) -> SymbolStoreError {
    SymbolStoreError::Io(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::symbol_store::ObjectTransmissionInfo;
    use fcp_prelude::{ObjectHeader, Provenance, StorageMeta};
    use tempfile::TempDir;

    fn test_zone() -> ZoneId {
        ZoneId::work()
    }

    const fn test_object_id(seed: u8) -> ObjectId {
        ObjectId::from_bytes([seed; 32])
    }

    fn test_schema() -> fcp_cbor::SchemaId {
        fcp_cbor::SchemaId::new(
            "fcp.test",
            "DurableStoreObject",
            semver::Version::new(1, 0, 0),
        )
    }

    fn test_object(seed: u8) -> StoredObject {
        let zone = test_zone();
        StoredObject {
            object_id: test_object_id(seed),
            header: ObjectHeader {
                encryption_kind: Default::default(),
                schema: test_schema(),
                zone_id: zone.clone(),
                created_at: 42,
                provenance: Provenance::new(zone),
                refs: Vec::new(),
                foreign_refs: Vec::new(),
                ttl_secs: None,
                placement: None,
            },
            body: vec![seed; 96],
            storage: StorageMeta {
                retention: RetentionClass::Pinned,
            },
        }
    }

    fn test_symbol_meta(seed: u8) -> ObjectSymbolMeta {
        ObjectSymbolMeta {
            object_id: test_object_id(seed),
            zone_id: test_zone(),
            oti: ObjectTransmissionInfo {
                transfer_length: 512,
                symbol_size: 128,
                source_blocks: 1,
                sub_blocks: 1,
                alignment: 8,
                payload_hash: None,
            },
            source_symbols: 4,
            first_symbol_at: 100,
        }
    }

    fn high_k_symbol_meta(seed: u8) -> ObjectSymbolMeta {
        let mut meta = test_symbol_meta(seed);
        meta.source_symbols = 56_403;
        meta.oti.transfer_length = u64::from(meta.source_symbols) * u64::from(meta.oti.symbol_size);
        meta
    }

    fn test_symbol(seed: u8, esi: u32, source_node: u64) -> StoredSymbol {
        StoredSymbol {
            meta: SymbolMeta {
                object_id: test_object_id(seed),
                esi,
                zone_id: test_zone(),
                source_node: Some(source_node),
                stored_at: 100 + u64::from(esi),
            },
            data: Bytes::from(vec![seed.wrapping_add(esi as u8); 128]),
        }
    }

    #[derive(Debug)]
    struct PausedFirstVerification {
        entered: ParkingMutex<Option<tokio::sync::oneshot::Sender<()>>>,
        resume: ParkingMutex<std::sync::mpsc::Receiver<()>>,
    }

    impl ObjectIdVerifier for PausedFirstVerification {
        fn verify(&self, _object: &StoredObject) -> Result<(), ObjectStoreError> {
            if let Some(entered) = self.entered.lock().take() {
                entered.send(()).expect("signal admitted write");
                self.resume
                    .lock()
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("release admitted write");
            }
            Ok(())
        }
    }

    /// Occupy the sole blocking worker in a current-thread test runtime. A
    /// durable transaction must still acquire its async guards and yield while
    /// queued; no test hook is needed in the production disk path.
    async fn occupy_blocking_worker() -> (std::sync::mpsc::Sender<()>, tokio::task::JoinHandle<()>)
    {
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        let worker = tokio::task::spawn_blocking(move || {
            entered.send(()).unwrap();
            resume
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("release blocking worker");
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), started)
            .await
            .unwrap()
            .unwrap();
        (release, worker)
    }

    fn stored_file_bytes(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
        fs::read_dir(root)
            .expect("list store files")
            .map(|entry| {
                let path = entry.expect("store entry").path();
                let bytes = fs::read(&path).expect("read store file");
                (path, bytes)
            })
            .collect()
    }

    /// Retain the original buffered encoding as an independent, small fixture
    /// oracle for the streaming writer and its on-disk authentication bytes.
    fn snapshot_fixture_bytes<T: Serialize>(
        seq: u64,
        payload: &T,
        mac_key: Option<&[u8; 32]>,
    ) -> Vec<u8> {
        let version = if mac_key.is_some() {
            SNAPSHOT_VERSION_V2
        } else {
            SNAPSHOT_VERSION_V1
        };
        let authenticated = serde_json::to_vec(&(version, seq, payload)).unwrap();
        let checksum = mac_key.map_or_else(
            || *blake3::hash(&authenticated).as_bytes(),
            |key| *blake3::keyed_hash(key, &authenticated).as_bytes(),
        );
        serde_json::to_vec(&SnapshotEnvelope {
            version,
            last_seq: seq,
            checksum,
            payload,
        })
        .unwrap()
    }

    fn wal_fixture_bytes<T: Serialize>(seq: u64, op: &T, mac_key: Option<&[u8; 32]>) -> Vec<u8> {
        let version = if mac_key.is_some() {
            WAL_VERSION_V2
        } else {
            WAL_VERSION_V1
        };
        let authenticated = serde_json::to_vec(&(version, seq, op)).unwrap();
        let checksum = mac_key.map_or_else(
            || *blake3::hash(&authenticated).as_bytes(),
            |key| *blake3::keyed_hash(key, &authenticated).as_bytes(),
        );
        let mut bytes = serde_json::to_vec(&WalEnvelope {
            version,
            seq,
            checksum,
            op,
        })
        .unwrap();
        bytes.push(b'\n');
        bytes
    }

    #[test]
    fn durable_envelope_bounds_include_metadata_and_wal_newline() {
        let temp_dir = TempDir::new().unwrap();
        let payload = serde_json::json!({
            "text": "quote: \" newline: \n unicode: λ",
            "bytes": [0, 1, 255],
            "nested": { "empty": [], "enabled": true },
        });
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            let root = temp_dir.path().join(mac_key.is_some().to_string());
            fs::create_dir(&root).unwrap();
            let snapshot_path = root.join("snapshot.json");
            let snapshot_bytes = snapshot_fixture_bytes(1, &payload, mac_key.as_ref());
            let snapshot_cap = snapshot_bytes.len() as u64;
            write_snapshot(&snapshot_path, 1, &payload, mac_key.as_ref(), snapshot_cap).unwrap();
            assert_eq!(fs::read(&snapshot_path).unwrap(), snapshot_bytes);
            let (recovered, seq) = read_snapshot::<serde_json::Value>(
                &snapshot_path,
                mac_key.as_ref(),
                false,
                snapshot_cap,
                &mut None,
            )
            .unwrap()
            .unwrap();
            assert_eq!(recovered, payload);
            assert_eq!(seq, 1);
            assert!(
                read_snapshot::<serde_json::Value>(
                    &snapshot_path,
                    mac_key.as_ref(),
                    false,
                    snapshot_cap - 1,
                    &mut None,
                )
                .is_err()
            );

            let wal_path = root.join("wal.jsonl");
            let wal_bytes = wal_fixture_bytes(1, &payload, mac_key.as_ref());
            append_wal_record(&wal_path, 1, &payload, mac_key.as_ref(), wal_bytes.len()).unwrap();
            assert_eq!(fs::read(&wal_path).unwrap(), wal_bytes);
            let mut records = Vec::new();
            replay_wal_records::<serde_json::Value, DurableIoError>(
                WalView::capture(&wal_path).unwrap(),
                0,
                mac_key.as_ref(),
                false,
                DurableAccess::ReadWrite,
                wal_bytes.len(),
                &mut None,
                |record| {
                    records.push(record);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].op, payload);

            let before = stored_file_bytes(&root);
            assert!(matches!(
                write_snapshot(&snapshot_path, 1, &payload, mac_key.as_ref(), snapshot_cap - 1),
                Err(DurableIoError::RejectedBeforeWrite(reason)) if reason.contains("exceeds")
            ));
            // The JSON envelope itself fits. Only its final newline crosses
            // this cap; appending it would produce a record recovery refuses.
            let next_cap = wal_fixture_bytes(2, &payload, mac_key.as_ref()).len() - 1;
            assert!(matches!(
                append_wal_record(&wal_path, 2, &payload, mac_key.as_ref(), next_cap),
                Err(DurableIoError::RejectedBeforeWrite(reason)) if reason.contains("exceeds")
            ));
            assert_eq!(stored_file_bytes(&root), before);
        }
    }

    #[test]
    fn wal_recovery_retains_at_most_one_decoded_record() {
        use std::cell::Cell;

        thread_local! {
            static LIVE_RECORDS: Cell<usize> = const { Cell::new(0) };
            static PEAK_RECORDS: Cell<usize> = const { Cell::new(0) };
        }

        #[derive(Serialize)]
        struct TrackedRecord(u64);

        impl<'de> Deserialize<'de> for TrackedRecord {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = u64::deserialize(deserializer)?;
                let live = LIVE_RECORDS.with(|count| {
                    count.set(count.get() + 1);
                    count.get()
                });
                PEAK_RECORDS.with(|peak| peak.set(peak.get().max(live)));
                Ok(Self(value))
            }
        }

        impl Drop for TrackedRecord {
            fn drop(&mut self) {
                LIVE_RECORDS.with(|count| count.set(count.get() - 1));
            }
        }

        let temp_dir = TempDir::new().unwrap();
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            let path = temp_dir.path().join(format!("{}.jsonl", mac_key.is_some()));
            let mut file = File::create(&path).unwrap();
            for seq in 1..=256_u64 {
                file.write_all(&wal_fixture_bytes(seq, &seq, mac_key.as_ref()))
                    .unwrap();
            }
            file.sync_all().unwrap();
            drop(file);

            for access in [DurableAccess::ReadOnly, DurableAccess::ReadWrite] {
                PEAK_RECORDS.with(|peak| peak.set(0));
                let mut last_seq = 64;
                replay_wal_records::<TrackedRecord, DurableIoError>(
                    WalView::capture(&path).unwrap(),
                    last_seq,
                    mac_key.as_ref(),
                    false,
                    access,
                    MAX_WAL_RECORD_BYTES,
                    &mut None,
                    |record| {
                        assert_eq!(LIVE_RECORDS.with(Cell::get), 1);
                        assert_eq!(record.seq, last_seq + 1);
                        assert_eq!(record.op.0, record.seq);
                        last_seq = record.seq;
                        Ok(())
                    },
                )
                .unwrap();
                assert_eq!(last_seq, 256);
                assert_eq!(LIVE_RECORDS.with(Cell::get), 0);
                assert_eq!(PEAK_RECORDS.with(Cell::get), 1);
            }
        }
    }

    #[tokio::test]
    async fn bounded_object_observer_shares_snapshot_and_wal_budget_without_writes() {
        let directory = TempDir::new().unwrap();
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            let mut config =
                DurableObjectStoreConfig::new(directory.path().join(mac_key.is_some().to_string()));
            config.mac_key = mac_key;
            config.checkpoint_after_ops = 0;
            config.max_bytes = 3 * DurableObjectState::object_size(&test_object(1));
            let writer = DurableObjectStore::open(config.clone()).unwrap();
            writer.put(test_object(1)).await.unwrap();
            writer.checkpoint().await.unwrap();
            writer.put(test_object(2)).await.unwrap();
            let snapshot_bytes = fs::metadata(&writer.snapshot_path).unwrap().len();
            let wal_bytes = fs::metadata(&writer.wal_path).unwrap().len();
            let total_bytes = snapshot_bytes + wal_bytes;
            assert!(snapshot_bytes > 0 && wal_bytes > 0);
            let before = stored_file_bytes(&config.root_dir);

            for budget in [0, snapshot_bytes - 1, total_bytes - 1] {
                assert!(
                    DurableObjectStore::open_read_only_bounded(config.clone(), budget).is_err()
                );
                assert_eq!(stored_file_bytes(&config.root_dir), before);
            }
            let reader =
                DurableObjectStore::open_read_only_bounded(config.clone(), total_bytes).unwrap();
            assert!(reader.exists(&test_object_id(1)).await);
            assert!(reader.exists(&test_object_id(2)).await);
            assert!(reader.put(test_object(3)).await.is_err());
            assert!(reader.checkpoint().await.is_err());
            assert_eq!(stored_file_bytes(&config.root_dir), before);

            let mut insufficient_live_quota = config.clone();
            insufficient_live_quota.max_bytes = DurableObjectState::object_size(&test_object(1));
            assert!(matches!(
                DurableObjectStore::open_read_only_bounded(insufficient_live_quota, total_bytes),
                Err(ObjectStoreError::QuotaExceeded { .. })
            ));
            assert_eq!(stored_file_bytes(&config.root_dir), before);

            // Observing while the writer is alive does not acquire its lock or
            // stop new commits. The next view must account for the larger WAL.
            writer.put(test_object(3)).await.unwrap();
            assert!(!reader.exists(&test_object_id(3)).await);
            assert!(
                DurableObjectStore::open_read_only_bounded(config.clone(), total_bytes).is_err()
            );
            let grown_bytes = snapshot_bytes + fs::metadata(&writer.wal_path).unwrap().len();
            let fresh = DurableObjectStore::open_read_only_bounded(config, grown_bytes).unwrap();
            assert!(fresh.exists(&test_object_id(3)).await);
        }
    }

    #[test]
    fn writer_excluded_observers_hold_the_lock_until_the_last_view_drops() {
        let directory = TempDir::new().unwrap();
        let config = DurableObjectStoreConfig::new(directory.path());
        let observe =
            || DurableObjectStore::open_read_only_writer_excluded_bounded(config.clone(), 1024);
        assert!(observe().is_err());
        assert!(stored_file_bytes(directory.path()).is_empty());

        let writer = DurableObjectStore::open(config.clone()).unwrap();
        assert!(observe().is_err());
        drop(writer);

        let first = observe().unwrap();
        let second = observe().unwrap();
        assert!(DurableObjectStore::open(config.clone()).is_err());
        drop(first);
        assert!(DurableObjectStore::open(config.clone()).is_err());
        drop(second);
        let writer = DurableObjectStore::open(config.clone()).unwrap();
        drop(writer);

        // A failed observational recovery cannot repair the WAL or retain the lock.
        let wal = directory.path().join("objects.wal.jsonl");
        fs::write(&wal, b"{").unwrap();
        assert!(observe().is_err());
        assert_eq!(fs::read(&wal).unwrap(), b"{");
        let _writer = DurableObjectStore::open(config).unwrap();
        assert!(fs::read(&wal).unwrap().is_empty());
    }

    #[test]
    fn bounded_object_observer_never_creates_missing_storage() {
        let directory = TempDir::new().unwrap();
        let root = directory.path().join("missing");
        for budget in [0, 1, 1024] {
            assert!(
                DurableObjectStore::open_read_only_bounded(
                    DurableObjectStoreConfig::new(&root),
                    budget
                )
                .is_err()
            );
            assert!(!root.exists());
        }
    }

    #[tokio::test]
    async fn bounded_symbol_observer_shares_snapshot_and_wal_budget_without_writes() {
        let directory = TempDir::new().unwrap();
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            let mut config =
                DurableSymbolStoreConfig::new(directory.path().join(mac_key.is_some().to_string()));
            config.mac_key = mac_key;
            config.checkpoint_after_ops = 0;
            let writer = DurableSymbolStore::open(config.clone()).unwrap();
            writer.put_object_meta(test_symbol_meta(1)).await.unwrap();
            writer.put_symbol(test_symbol(1, 0, 2)).await.unwrap();
            writer.checkpoint().await.unwrap();
            writer.put_symbol(test_symbol(1, 1, 2)).await.unwrap();
            let snapshot_bytes = fs::metadata(&writer.snapshot_path).unwrap().len();
            let total_bytes = snapshot_bytes + fs::metadata(&writer.wal_path).unwrap().len();
            let before = stored_file_bytes(&config.root_dir);

            for budget in [0, snapshot_bytes - 1, total_bytes - 1] {
                assert!(
                    DurableSymbolStore::open_read_only_bounded(config.clone(), budget).is_err()
                );
                assert_eq!(stored_file_bytes(&config.root_dir), before);
            }
            let reader =
                DurableSymbolStore::open_read_only_bounded(config.clone(), total_bytes).unwrap();
            assert_eq!(reader.symbol_count(&test_object_id(1)).await, 2);
            assert!(reader.put_symbol(test_symbol(1, 2, 2)).await.is_err());
            assert!(reader.checkpoint().await.is_err());
            assert_eq!(stored_file_bytes(&config.root_dir), before);

            let mut insufficient_live_quota = config.clone();
            insufficient_live_quota.max_bytes = writer.storage_used().await - 1;
            assert!(matches!(
                DurableSymbolStore::open_read_only_bounded(insufficient_live_quota, total_bytes),
                Err(SymbolStoreError::QuotaExceeded { .. })
            ));
            assert_eq!(stored_file_bytes(&config.root_dir), before);

            writer.put_symbol(test_symbol(1, 2, 2)).await.unwrap();
            assert_eq!(reader.symbol_count(&test_object_id(1)).await, 2);
            assert!(
                DurableSymbolStore::open_read_only_bounded(config.clone(), total_bytes).is_err()
            );
            let grown_bytes = snapshot_bytes + fs::metadata(&writer.wal_path).unwrap().len();
            let fresh = DurableSymbolStore::open_read_only_bounded(config, grown_bytes).unwrap();
            assert_eq!(fresh.symbol_count(&test_object_id(1)).await, 3);
        }
    }

    #[test]
    fn bounded_symbol_observer_never_creates_missing_storage() {
        let directory = TempDir::new().unwrap();
        let root = directory.path().join("missing");
        for budget in [0, 1, 1024] {
            assert!(
                DurableSymbolStore::open_read_only_bounded(
                    DurableSymbolStoreConfig::new(&root),
                    budget,
                )
                .is_err()
            );
            assert!(!root.exists());
        }
    }

    #[tokio::test]
    async fn observer_rejects_old_snapshot_paired_with_compacted_wal() {
        let directory = TempDir::new().unwrap();
        let mut config = DurableObjectStoreConfig::new(directory.path().to_path_buf());
        config.checkpoint_after_ops = 0;
        let writer = DurableObjectStore::open(config.clone()).unwrap();
        writer.put(test_object(1)).await.unwrap();
        writer.checkpoint().await.unwrap();
        writer.put(test_object(2)).await.unwrap();

        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        let reader_config = config.clone();
        let reader = tokio::task::spawn_blocking(move || {
            DurableObjectStore::open_read_only_with_verifier(
                reader_config,
                Some(Arc::new(PausedFirstVerification {
                    entered: ParkingMutex::new(Some(entered)),
                    resume: ParkingMutex::new(resume),
                })),
            )
        });
        started.await.unwrap();
        writer.checkpoint().await.unwrap();
        release.send(()).unwrap();
        assert!(matches!(reader.await.unwrap(),
            Err(ObjectStoreError::Io(reason)) if reason.contains("shortened during recovery")));
        let fresh = DurableObjectStore::open_read_only(config).unwrap();
        assert!(fresh.exists(&test_object_id(2)).await);
    }

    #[test]
    fn recovery_budget_does_not_follow_a_growing_wal() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("growing.wal");
        append_wal_record(&path, 1, &1_u64, None, MAX_WAL_RECORD_BYTES).unwrap();
        let initial_bytes = fs::metadata(&path).unwrap().len();
        let mut budget = Some(initial_bytes);
        let mut seen = Vec::new();
        replay_wal_records::<u64, DurableIoError>(
            WalView::capture(&path).unwrap(),
            0,
            None,
            false,
            DurableAccess::ReadOnly,
            MAX_WAL_RECORD_BYTES,
            &mut budget,
            |record| {
                seen.push(record.seq);
                append_wal_record(&path, 2, &2_u64, None, MAX_WAL_RECORD_BYTES)?;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(seen, vec![1]);
        assert_eq!(budget, Some(0));
        assert!(fs::metadata(path).unwrap().len() > initial_bytes);
    }

    #[tokio::test]
    async fn streaming_recovery_preserves_churned_object_and_symbol_state() {
        let temp_dir = TempDir::new().unwrap();
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            let root = temp_dir.path().join(mac_key.is_some().to_string());
            let mut object_config = DurableObjectStoreConfig::new(&root);
            object_config.mac_key = mac_key;
            object_config.checkpoint_after_ops = 0;
            object_config.max_bytes = 2 * DurableObjectState::object_size(&test_object(1));
            let mut symbol_config = DurableSymbolStoreConfig::new(&root);
            symbol_config.mac_key = mac_key;
            symbol_config.checkpoint_after_ops = 0;
            symbol_config.max_bytes = 2
                * (object_metadata_size(&test_symbol_meta(1))
                    + DurableSymbolState::symbol_size(&test_symbol(1, 0, 7)));

            let objects = DurableObjectStore::open(object_config.clone()).unwrap();
            let symbols = DurableSymbolStore::open(symbol_config.clone()).unwrap();
            objects.put(test_object(1)).await.unwrap();
            objects.checkpoint().await.unwrap();
            symbols.put_object_meta(test_symbol_meta(1)).await.unwrap();
            symbols.put_symbol(test_symbol(1, 0, 7)).await.unwrap();
            symbols.checkpoint().await.unwrap();

            // The log grows while the live state and quota stay small. Each
            // historical payload must be released when its delete is replayed.
            for seed in 2..=65 {
                objects.put(test_object(seed)).await.unwrap();
                objects.delete(&test_object_id(seed)).await.unwrap();
                symbols
                    .put_object_meta(test_symbol_meta(seed))
                    .await
                    .unwrap();
                symbols.put_symbol(test_symbol(seed, 0, 7)).await.unwrap();
                symbols
                    .delete_symbol(&test_object_id(seed), 0)
                    .await
                    .unwrap();
                symbols.delete_object(&test_object_id(seed)).await.unwrap();
            }
            objects.put(test_object(100)).await.unwrap();
            symbols.put_symbol(test_symbol(1, 1, 8)).await.unwrap();
            drop(objects);
            drop(symbols);
            let before = stored_file_bytes(&root);

            for access in [DurableAccess::ReadOnly, DurableAccess::ReadWrite] {
                let objects =
                    DurableObjectStore::open_with_access(object_config.clone(), None, access)
                        .unwrap();
                let symbols =
                    DurableSymbolStore::open_with_access(symbol_config.clone(), access).unwrap();
                assert_eq!(objects.last_seq.load(Ordering::SeqCst), 130);
                assert_eq!(symbols.last_seq.load(Ordering::SeqCst), 259);
                assert_eq!(
                    objects.get(&test_object_id(100)).await.unwrap().body,
                    test_object(100).body
                );
                assert!(!objects.exists(&test_object_id(65)).await);
                assert_eq!(
                    objects.state.lock().await.used_bytes,
                    object_config.max_bytes
                );
                assert_eq!(symbols.symbol_count(&test_object_id(1)).await, 2);
                assert_eq!(
                    symbols.state.lock().await.used_bytes,
                    object_metadata_size(&test_symbol_meta(1))
                        + 2 * DurableSymbolState::symbol_size(&test_symbol(1, 0, 7))
                );
                assert_eq!(stored_file_bytes(&root), before);
            }

            // A replayed head must remain writable without reusing a sequence.
            let objects = DurableObjectStore::open(object_config.clone()).unwrap();
            objects.delete(&test_object_id(100)).await.unwrap();
            objects.checkpoint().await.unwrap();
            drop(objects);
            let symbols = DurableSymbolStore::open(symbol_config.clone()).unwrap();
            symbols.delete_symbol(&test_object_id(1), 1).await.unwrap();
            symbols.checkpoint().await.unwrap();
            drop(symbols);
            let objects = DurableObjectStore::open(object_config).unwrap();
            let symbols = DurableSymbolStore::open(symbol_config).unwrap();
            assert_eq!(objects.last_seq.load(Ordering::SeqCst), 131);
            assert_eq!(symbols.last_seq.load(Ordering::SeqCst), 260);
            assert!(!objects.exists(&test_object_id(100)).await);
            assert_eq!(symbols.symbol_count(&test_object_id(1)).await, 1);
        }
    }

    #[tokio::test]
    async fn object_semantic_recovery_failure_preserves_torn_wal_and_typed_error() {
        let temp_dir = TempDir::new().unwrap();
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            let mut config =
                DurableObjectStoreConfig::new(temp_dir.path().join(mac_key.is_some().to_string()));
            config.mac_key = mac_key;
            config.checkpoint_after_ops = 0;
            let store = DurableObjectStore::open(config.clone()).unwrap();
            store.put(test_object(1)).await.unwrap();
            let wal_path = store.wal_path.clone();
            drop(store);
            let mut file = OpenOptions::new().append(true).open(&wal_path).unwrap();
            file.write_all(&wal_fixture_bytes(
                2,
                &ObjectWalOp::Delete {
                    object_id: test_object_id(99),
                },
                mac_key.as_ref(),
            ))
            .unwrap();
            file.write_all(b"{\"version\":").unwrap();
            file.sync_all().unwrap();
            drop(file);
            let before = stored_file_bytes(&config.root_dir);

            for access in [DurableAccess::ReadOnly, DurableAccess::ReadWrite] {
                assert!(matches!(
                    DurableObjectStore::open_with_access(config.clone(), None, access),
                    Err(ObjectStoreError::NotFound(id)) if id == test_object_id(99)
                ));
                assert_eq!(stored_file_bytes(&config.root_dir), before);
            }
        }
    }

    #[tokio::test]
    async fn symbol_semantic_recovery_failure_preserves_torn_wal_and_typed_error() {
        let temp_dir = TempDir::new().unwrap();
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            let mut config =
                DurableSymbolStoreConfig::new(temp_dir.path().join(mac_key.is_some().to_string()));
            config.mac_key = mac_key;
            config.checkpoint_after_ops = 0;
            let store = DurableSymbolStore::open(config.clone()).unwrap();
            store.put_object_meta(test_symbol_meta(1)).await.unwrap();
            let wal_path = store.wal_path.clone();
            drop(store);
            let mut file = OpenOptions::new().append(true).open(&wal_path).unwrap();
            file.write_all(&wal_fixture_bytes(
                2,
                &SymbolWalOp::PutSymbol(PersistentStoredSymbol {
                    meta: test_symbol(1, 0, 7).meta,
                    data: vec![1; 64],
                }),
                mac_key.as_ref(),
            ))
            .unwrap();
            file.write_all(b"{\"version\":").unwrap();
            file.sync_all().unwrap();
            drop(file);
            let before = stored_file_bytes(&config.root_dir);

            for access in [DurableAccess::ReadOnly, DurableAccess::ReadWrite] {
                assert!(matches!(
                    DurableSymbolStore::open_with_access(config.clone(), access),
                    Err(SymbolStoreError::InvalidSymbol { reason }) if reason.contains("Symbol size mismatch")
                ));
                assert_eq!(stored_file_bytes(&config.root_dir), before);
            }
        }
    }

    #[test]
    fn durable_writer_limits_stop_streaming_payload_before_file_creation() {
        use std::cell::Cell;

        struct HugeSequence(Cell<usize>);

        impl Serialize for HugeSequence {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                use serde::ser::SerializeSeq;

                let mut seq = serializer.serialize_seq(Some(1_000_000))?;
                for _ in 0..1_000_000 {
                    self.0.set(self.0.get() + 1);
                    seq.serialize_element(&u64::MAX)?;
                }
                seq.end()
            }
        }

        let temp_dir = TempDir::new().unwrap();
        let payload = HugeSequence(Cell::new(0));
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            for snapshot in [false, true] {
                payload.0.set(0);
                let path = temp_dir
                    .path()
                    .join(format!("{snapshot}-{}", mac_key.is_some()));
                let result = if snapshot {
                    write_snapshot(&path, 1, &payload, mac_key.as_ref(), 128)
                } else {
                    append_wal_record(&path, 1, &payload, mac_key.as_ref(), 128)
                };
                assert!(matches!(
                    result,
                    Err(DurableIoError::RejectedBeforeWrite(_))
                ));
                assert!(
                    payload.0.get() < 16,
                    "serializer must stop at the small budget"
                );
                assert!(!path.exists());
                assert!(stored_file_bytes(temp_dir.path()).is_empty());
            }
        }
    }

    #[test]
    fn snapshot_recovery_accounts_for_trailing_bytes_and_rejects_a_second_value() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("snapshot.json");
        for key in [None, Some(TEST_MAC_KEY)] {
            let payload = vec![19_u32; 12_000];
            let mut bytes = snapshot_fixture_bytes(7, &payload, key.as_ref());
            bytes.extend(std::iter::repeat_n(b' ', 16_384));
            fs::write(&path, &bytes).unwrap();
            let mut budget = Some(bytes.len() as u64);
            let (recovered, seq) = read_snapshot::<Vec<u32>>(
                &path, key.as_ref(), false, MAX_SNAPSHOT_BYTES, &mut budget,
            ).unwrap().unwrap();
            assert_eq!(recovered, payload);
            assert_eq!(seq, 7);
            assert_eq!(budget, Some(0));

            bytes.extend_from_slice(b"null");
            fs::write(&path, &bytes).unwrap();
            assert!(read_snapshot::<Vec<u32>>(
                &path, key.as_ref(), false, MAX_SNAPSHOT_BYTES, &mut None,
            ).is_err());
        }
    }

    #[test]
    fn checkpoint_indexes_borrow_payloads_and_preserve_the_owned_wire_format() {
        let mut objects = DurableObjectState::default();
        let mut symbols = DurableSymbolState::default();
        for seed in [2, 1] {
            objects.insert_loaded(test_object(seed));
            let meta = test_symbol_meta(seed);
            let entries = [2, 0].map(|esi| (esi, test_symbol(seed, esi, 3)));
            symbols.objects.insert(
                meta.object_id,
                DurableObjectSymbols {
                    meta,
                    symbols: entries.into_iter().collect(),
                },
            );
        }

        let object_view = objects.to_snapshot();
        let symbol_view = symbols.to_snapshot();
        for object in &object_view.objects {
            assert!(std::ptr::eq(*object, &objects.objects[&object.object_id]));
        }
        for entry in &symbol_view.objects {
            let stored = &symbols.objects[&entry.meta.object_id];
            assert!(std::ptr::eq(entry.meta, &stored.meta));
            for symbol in &entry.symbols {
                let original = &stored.symbols[&symbol.meta.esi];
                assert!(std::ptr::eq(symbol.data, original.data.as_ref()));
            }
        }

        let legacy_objects = ObjectSnapshot {
            objects: [1, 2].into_iter().map(test_object).collect(),
        };
        let legacy_symbols = SymbolSnapshot {
            objects: [1, 2].into_iter().map(|seed| SymbolSnapshotEntry {
                meta: test_symbol_meta(seed),
                symbols: [0, 2].into_iter().map(|esi| {
                    let symbol = test_symbol(seed, esi, 3);
                    PersistentStoredSymbol { meta: symbol.meta, data: symbol.data.to_vec() }
                }).collect(),
            }).collect(),
        };
        for key in [None, Some(TEST_MAC_KEY)] {
            assert_eq!(snapshot_fixture_bytes(7, &object_view, key.as_ref()),
                       snapshot_fixture_bytes(7, &legacy_objects, key.as_ref()));
            assert_eq!(snapshot_fixture_bytes(7, &symbol_view, key.as_ref()),
                       snapshot_fixture_bytes(7, &legacy_symbols, key.as_ref()));
        }
    }

    #[tokio::test]
    async fn oversized_object_checkpoint_and_wal_refusals_preserve_recovery_chain() {
        let temp_dir = TempDir::new().unwrap();
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            let mut config =
                DurableObjectStoreConfig::new(temp_dir.path().join(mac_key.is_some().to_string()));
            config.mac_key = mac_key;
            config.checkpoint_after_ops = 0;
            let store = DurableObjectStore::open(config.clone()).unwrap();
            store.put(test_object(1)).await.unwrap();
            store.checkpoint().await.unwrap();
            store.put(test_object(2)).await.unwrap();
            let before = stored_file_bytes(&config.root_dir);
            let used = store.storage_used().await;
            let op = ObjectWalOp::Put(Box::new(test_object(3)));
            let wal_cap = wal_fixture_bytes(3, &op, mac_key.as_ref()).len() - 1;
            assert!(matches!(
                store.record_mutation(op, wal_cap).await,
                Err(ObjectStoreError::Io(reason)) if reason.contains("exceeds")
            ));
            assert_eq!(store.last_seq.load(Ordering::SeqCst), 2);
            assert_eq!(store.storage_used().await, used);
            assert!(!store.exists(&test_object_id(3)).await);

            {
                let state = store.state.lock().await;
                assert!(state.write_fence.is_none());
                let cap = snapshot_fixture_bytes(2, &state.to_snapshot(), mac_key.as_ref()).len()
                    as u64
                    - 1;
                assert!(matches!(
                    DurableObjectStore::checkpoint_state(
                        &state,
                        &store.snapshot_path,
                        &store.wal_path,
                        2,
                        mac_key.as_ref(),
                        cap,
                    ),
                    Err(ObjectStoreError::Io(reason)) if reason.contains("exceeds")
                ));
            }
            assert_eq!(stored_file_bytes(&config.root_dir), before);
            let observer = DurableObjectStore::open_read_only(config.clone()).unwrap();
            for seed in [1, 2] {
                assert_eq!(
                    observer.get(&test_object_id(seed)).await.unwrap().body,
                    test_object(seed).body
                );
            }
            assert!(!observer.exists(&test_object_id(3)).await);
            drop(observer);

            // A proven pre-write refusal does not fence the live store. A
            // later valid mutation remains replayable across both recovery
            // and a subsequent successful checkpoint.
            store.put(test_object(3)).await.unwrap();
            drop(store);
            let recovered = DurableObjectStore::open(config.clone()).unwrap();
            for seed in [1, 2, 3] {
                assert_eq!(
                    recovered.get(&test_object_id(seed)).await.unwrap().body,
                    test_object(seed).body
                );
            }
            recovered.checkpoint().await.unwrap();
            drop(recovered);
            let recovered = DurableObjectStore::open(config).unwrap();
            assert_eq!(recovered.last_seq.load(Ordering::SeqCst), 3);
            for seed in [1, 2, 3] {
                assert!(recovered.exists(&test_object_id(seed)).await);
            }
        }
    }

    #[tokio::test]
    async fn oversized_symbol_checkpoint_and_wal_refusals_preserve_recovery_chain() {
        let temp_dir = TempDir::new().unwrap();
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            let mut config =
                DurableSymbolStoreConfig::new(temp_dir.path().join(mac_key.is_some().to_string()));
            config.mac_key = mac_key;
            config.checkpoint_after_ops = 0;
            let store = DurableSymbolStore::open(config.clone()).unwrap();
            store.put_object_meta(test_symbol_meta(1)).await.unwrap();
            store.put_symbol(test_symbol(1, 0, 7)).await.unwrap();
            store.checkpoint().await.unwrap();
            store.put_symbol(test_symbol(1, 1, 7)).await.unwrap();
            let before = stored_file_bytes(&config.root_dir);
            let used = store.storage_used().await;
            let symbol = test_symbol(1, 2, 7);
            let op = SymbolWalOp::PutSymbol(PersistentStoredSymbol {
                meta: symbol.meta,
                data: symbol.data.to_vec(),
            });
            let wal_cap = wal_fixture_bytes(4, &op, mac_key.as_ref()).len() - 1;
            assert!(matches!(
                store.record_mutation(op, wal_cap).await,
                Err(SymbolStoreError::Io(reason)) if reason.contains("exceeds")
            ));
            assert_eq!(store.last_seq.load(Ordering::SeqCst), 3);
            assert_eq!(store.storage_used().await, used);
            assert_eq!(store.symbol_count(&test_object_id(1)).await, 2);
            assert!(store.state.lock().await.write_fence.is_none());

            {
                let _guard = store.write_guard.lock().await;
                let state = store.state.lock().await;
                let cap = snapshot_fixture_bytes(3, &state.to_snapshot(), mac_key.as_ref()).len()
                    as u64
                    - 1;
                assert!(matches!(
                    DurableSymbolStore::checkpoint_state(
                        &state,
                        &store.snapshot_path,
                        &store.wal_path,
                        3,
                        mac_key.as_ref(),
                        cap,
                    ),
                    Err(SymbolStoreError::Io(reason)) if reason.contains("exceeds")
                ));
            }
            assert_eq!(stored_file_bytes(&config.root_dir), before);
            let observer = DurableSymbolStore::open_read_only(config.clone()).unwrap();
            for esi in [0, 1] {
                assert_eq!(
                    observer
                        .get_symbol(&test_object_id(1), esi)
                        .await
                        .unwrap()
                        .data,
                    test_symbol(1, esi, 7).data
                );
            }
            assert_eq!(observer.symbol_count(&test_object_id(1)).await, 2);
            drop(observer);

            store.put_symbol(test_symbol(1, 2, 7)).await.unwrap();
            drop(store);
            let recovered = DurableSymbolStore::open(config.clone()).unwrap();
            for esi in [0, 1, 2] {
                assert_eq!(
                    recovered
                        .get_symbol(&test_object_id(1), esi)
                        .await
                        .unwrap()
                        .data,
                    test_symbol(1, esi, 7).data
                );
            }
            recovered.checkpoint().await.unwrap();
            drop(recovered);
            let recovered = DurableSymbolStore::open(config).unwrap();
            assert_eq!(recovered.last_seq.load(Ordering::SeqCst), 4);
            assert_eq!(recovered.symbol_count(&test_object_id(1)).await, 3);
        }
    }

    #[tokio::test]
    async fn read_only_object_store_never_creates_files_or_accepts_mutations() {
        let temp_dir = TempDir::new().unwrap();
        let missing = temp_dir.path().join("missing");
        assert!(
            DurableObjectStore::open_read_only(DurableObjectStoreConfig::new(&missing)).is_err()
        );
        assert!(!missing.exists());

        let config = DurableObjectStoreConfig::new(temp_dir.path());
        let reader = DurableObjectStore::open_read_only(config).unwrap();
        let before = stored_file_bytes(temp_dir.path());
        assert!(before.is_empty());
        for result in [
            reader.put(test_object(1)).await,
            reader.delete(&test_object_id(1)).await,
            reader
                .set_retention(&test_object_id(1), RetentionClass::Ephemeral)
                .await,
            reader.checkpoint().await,
        ] {
            assert!(
                matches!(result, Err(ObjectStoreError::Io(reason)) if reason.contains("read-only"))
            );
        }
        assert_eq!(reader.storage_used().await, 0);
        assert!(reader.list_zone(&test_zone()).await.is_empty());
        assert_eq!(stored_file_bytes(temp_dir.path()), before);
    }

    #[tokio::test]
    async fn read_only_object_store_observes_live_writer_without_changing_snapshot_or_wal() {
        let temp_dir = TempDir::new().unwrap();
        for checkpoint_after_ops in [0, 1] {
            let mut config = DurableObjectStoreConfig::new(
                temp_dir.path().join(checkpoint_after_ops.to_string()),
            );
            config.checkpoint_after_ops = checkpoint_after_ops;
            config.mac_key = Some([0x62; 32]);
            let writer = DurableObjectStore::open(config.clone()).unwrap();
            writer.put(test_object(1)).await.unwrap();
            let before = stored_file_bytes(&config.root_dir);
            assert!(DurableObjectStore::open(config.clone()).is_err());
            let reader = DurableObjectStore::open_read_only(config.clone()).unwrap();
            assert_eq!(
                reader.get(&test_object_id(1)).await.unwrap(),
                test_object(1)
            );
            assert_eq!(stored_file_bytes(&config.root_dir), before);

            writer.put(test_object(2)).await.unwrap();
            assert!(
                !reader.exists(&test_object_id(2)).await,
                "observational views are fixed"
            );
            let fresh = DurableObjectStore::open_read_only(config.clone()).unwrap();
            assert!(fresh.exists(&test_object_id(2)).await);
            let before = stored_file_bytes(&config.root_dir);
            for result in [
                fresh.put(test_object(3)).await,
                fresh.delete(&test_object_id(1)).await,
                fresh
                    .set_retention(&test_object_id(1), RetentionClass::Ephemeral)
                    .await,
                fresh.checkpoint().await,
            ] {
                assert!(
                    matches!(result, Err(ObjectStoreError::Io(reason)) if reason.contains("read-only"))
                );
            }
            assert_eq!(stored_file_bytes(&config.root_dir), before);
            assert_eq!(fresh.get(&test_object_id(1)).await.unwrap(), test_object(1));
        }
    }

    #[tokio::test]
    async fn read_only_object_store_rejects_unfinished_record_without_repairing_live_wal() {
        let temp_dir = TempDir::new().unwrap();
        let mut config = DurableObjectStoreConfig::new(temp_dir.path());
        config.checkpoint_after_ops = 0;
        let writer = DurableObjectStore::open(config.clone()).unwrap();
        writer.put(test_object(1)).await.unwrap();
        let op = ObjectWalOp::Put(Box::new(test_object(2)));
        let record = WalEnvelope {
            version: WAL_VERSION_V1,
            seq: 2,
            checksum: checksum_json(&(WAL_VERSION_V1, 2_u64, &op)).unwrap(),
            op,
        };
        let bytes = serde_json::to_vec(&record).unwrap();
        let mut wal = OpenOptions::new()
            .append(true)
            .open(&writer.wal_path)
            .unwrap();
        // A complete JSON value without its record terminator is still an
        // unfinished append. An observer must not accept or truncate it.
        wal.write_all(&bytes).unwrap();
        wal.sync_all().unwrap();
        let before = stored_file_bytes(temp_dir.path());
        assert!(DurableObjectStore::open_read_only(config.clone()).is_err());
        assert!(DurableObjectStore::open(config.clone()).is_err());
        assert_eq!(stored_file_bytes(temp_dir.path()), before);
        wal.write_all(b"\n").unwrap();
        wal.sync_all().unwrap();
        let complete = stored_file_bytes(temp_dir.path());
        let reader = DurableObjectStore::open_read_only(config).unwrap();
        assert!(reader.exists(&test_object_id(2)).await);
        assert_eq!(stored_file_bytes(temp_dir.path()), complete);
    }

    #[tokio::test]
    async fn read_only_object_store_preserves_authentication_and_content_id_checks() {
        use crate::object_id_verifier::KeyedObjectIdVerifier;
        use fcp_prelude::ObjectIdKey;

        let temp_dir = TempDir::new().unwrap();
        for checkpoint_after_ops in [0, 1] {
            let mut config = DurableObjectStoreConfig::new(
                temp_dir.path().join(checkpoint_after_ops.to_string()),
            );
            config.checkpoint_after_ops = checkpoint_after_ops;
            config.mac_key = Some([0x6A; 32]);
            let writer = DurableObjectStore::open(config.clone()).unwrap();
            writer.put(test_object(1)).await.unwrap();
            let before = stored_file_bytes(&config.root_dir);
            let mut wrong_key = config.clone();
            wrong_key.mac_key = Some([0x6B; 32]);
            assert!(matches!(
                DurableObjectStore::open_read_only(wrong_key),
                Err(ObjectStoreError::TamperedAuditEnvelope { .. })
            ));
            let verifier = KeyedObjectIdVerifier::new(HashMap::from([(
                test_zone(),
                ObjectIdKey::from_bytes([0x6C; 32]),
            )]));
            assert!(matches!(
                DurableObjectStore::open_read_only_with_verifier(
                    config.clone(),
                    Some(Arc::new(verifier))
                ),
                Err(ObjectStoreError::ContentIdMismatch { .. })
            ));
            assert_eq!(stored_file_bytes(&config.root_dir), before);
        }
    }

    #[tokio::test]
    async fn cancelled_object_worker_retains_exclusive_ownership_until_complete() {
        use std::time::Duration;

        let temp_dir = TempDir::new().unwrap();
        let config = DurableObjectStoreConfig::new(temp_dir.path());
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        let store = Arc::new(
            DurableObjectStore::open_with_verifier(
                config.clone(),
                Some(Arc::new(PausedFirstVerification {
                    entered: ParkingMutex::new(Some(entered)),
                    resume: ParkingMutex::new(resume),
                })),
            )
            .unwrap(),
        );
        let weak_state = Arc::downgrade(&store.state);
        let writer = Arc::clone(&store);
        let waiter = tokio::spawn(async move { writer.put(test_object(1)).await });
        tokio::time::timeout(Duration::from_secs(5), started)
            .await
            .unwrap()
            .unwrap();
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        drop(store);
        assert!(matches!(
            DurableObjectStore::open(config.clone()),
            Err(ObjectStoreError::Io(reason)) if reason.contains("exclusive")
        ));
        let retained = weak_state
            .upgrade()
            .expect("disk worker owns state and OS lock");
        release.send(()).unwrap();
        let finished = tokio::time::timeout(Duration::from_secs(5), retained.lock())
            .await
            .unwrap();
        assert!(finished.objects.contains_key(&test_object_id(1)));
        drop(finished);
        drop(retained);
        // Waking this reader can precede the worker's final owned-guard drop.
        // Wait for actual OS ownership release, not a scheduling coincidence.
        let reopened = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match DurableObjectStore::open(config.clone()) {
                    Ok(store) => break store,
                    Err(ObjectStoreError::Io(reason)) if reason.contains("exclusive") => {
                        tokio::task::yield_now().await;
                    }
                    Err(error) => panic!("reopen failed after worker completion: {error}"),
                }
            }
        })
        .await
        .unwrap();
        assert!(reopened.exists(&test_object_id(1)).await);
    }

    #[cfg(unix)]
    #[test]
    fn object_writer_lock_rejects_symlinks_without_touching_the_target() {
        let temp_dir = TempDir::new().unwrap();
        let target = temp_dir.path().join("unrelated");
        fs::write(&target, b"preserve").unwrap();
        std::os::unix::fs::symlink(&target, temp_dir.path().join(OBJECT_WRITER_LOCK_FILE)).unwrap();
        assert!(DurableObjectStore::open(DurableObjectStoreConfig::new(temp_dir.path())).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"preserve");
    }

    #[tokio::test]
    async fn read_only_symbol_store_preserves_files_and_rejects_all_writes() {
        let temp_dir = TempDir::new().unwrap();
        let missing = temp_dir.path().join("missing");
        assert!(
            DurableSymbolStore::open_read_only(DurableSymbolStoreConfig::new(&missing)).is_err()
        );
        assert!(!missing.exists());
        for checkpoint_after_ops in [0, 1] {
            let mut config = DurableSymbolStoreConfig::new(
                temp_dir.path().join(checkpoint_after_ops.to_string()),
            );
            config.checkpoint_after_ops = checkpoint_after_ops;
            let writer = DurableSymbolStore::open(config.clone()).unwrap();
            writer.put_object_meta(test_symbol_meta(1)).await.unwrap();
            writer.put_symbol(test_symbol(1, 0, 2)).await.unwrap();
            let before = stored_file_bytes(&config.root_dir);
            let reader = DurableSymbolStore::open_read_only(config.clone()).unwrap();
            assert_eq!(
                reader.get_symbol(&test_object_id(1), 0).await.unwrap().data,
                test_symbol(1, 0, 2).data
            );
            for result in [
                reader.put_object_meta(test_symbol_meta(2)).await,
                reader.put_symbol(test_symbol(1, 1, 2)).await,
                reader.delete_symbol(&test_object_id(1), 0).await,
                reader.delete_object(&test_object_id(1)).await,
                reader.checkpoint().await,
            ] {
                assert!(
                    matches!(result, Err(SymbolStoreError::Io(reason)) if reason.contains("read-only"))
                );
            }
            assert_eq!(stored_file_bytes(&config.root_dir), before);
            let mut wal = OpenOptions::new()
                .append(true)
                .open(&writer.wal_path)
                .unwrap();
            wal.write_all(b"{\"partial\":").unwrap();
            wal.sync_all().unwrap();
            let torn = stored_file_bytes(&config.root_dir);
            assert!(DurableSymbolStore::open_read_only(config.clone()).is_err());
            assert_eq!(stored_file_bytes(&config.root_dir), torn);
        }
    }

    #[tokio::test]
    async fn repair_pages_use_the_recovered_inventory_after_deletion() {
        let temp_dir = TempDir::new().unwrap();
        let mut config = DurableSymbolStoreConfig::new(temp_dir.path());
        config.mac_key = Some([0x41; 32]);
        let store = DurableSymbolStore::open(config.clone()).unwrap();
        let id = test_object_id(1);
        store.put_object_meta(test_symbol_meta(1)).await.unwrap();
        for esi in 0..4 {
            store.put_symbol(test_symbol(1, esi, 7)).await.unwrap();
        }
        store.checkpoint().await.unwrap();
        store.delete_symbol(&id, 0).await.unwrap();
        drop(store);

        let reader = DurableSymbolStore::open_read_only(config).unwrap();
        let mut sent = HashSet::from([0, 1]);
        let first = reader.select_symbol_esis(&id, &[3], &sent, 1).await;
        assert_eq!(first.esis, [3]);
        assert!(first.has_more);
        sent.extend(first.esis);
        let last = reader.select_symbol_esis(&id, &[], &sent, 1).await;
        assert_eq!(last.esis, [2]);
        assert!(!last.has_more);
    }

    #[tokio::test]
    async fn symbol_writer_ownership_preserves_acknowledged_data_across_reopen() {
        let temp_dir = TempDir::new().unwrap();
        let mut config = DurableSymbolStoreConfig::new(temp_dir.path());
        config.checkpoint_after_ops = 0;
        config.mac_key = Some([0x41; 32]);
        let writer = Arc::new(DurableSymbolStore::open(config.clone()).unwrap());
        writer.put_object_meta(test_symbol_meta(1)).await.unwrap();
        writer.put_symbol(test_symbol(1, 0, 7)).await.unwrap();
        let before = stored_file_bytes(temp_dir.path());

        assert!(matches!(
            DurableSymbolStore::open(config.clone()),
            Err(SymbolStoreError::Io(reason)) if reason.contains("exclusive")
        ));
        assert_eq!(stored_file_bytes(temp_dir.path()), before);
        let reader = DurableSymbolStore::open_read_only(config.clone()).unwrap();
        assert_eq!(reader.symbol_count(&test_object_id(1)).await, 1);

        // Object and symbol stores use separate files and may share a directory.
        let objects =
            DurableObjectStore::open(DurableObjectStoreConfig::new(temp_dir.path())).unwrap();
        objects.put(test_object(9)).await.unwrap();
        let retained = Arc::clone(&writer);
        drop(writer);
        assert!(DurableSymbolStore::open(config.clone()).is_err());
        retained.put_symbol(test_symbol(1, 1, 8)).await.unwrap();
        retained.checkpoint().await.unwrap();
        drop(retained);

        // A reader does not keep writer ownership after the writer is dropped.
        let reopened = DurableSymbolStore::open(config).unwrap();
        assert_eq!(reopened.symbol_count(&test_object_id(1)).await, 2);
        assert_eq!(
            reopened
                .get_symbol(&test_object_id(1), 0)
                .await
                .unwrap()
                .data,
            test_symbol(1, 0, 7).data
        );
        assert_eq!(reader.symbol_count(&test_object_id(1)).await, 1);
        assert!(objects.exists(&test_object_id(9)).await);
    }

    #[test]
    fn cancelled_symbol_put_finishes_without_blocking_reads_or_later_writes() {
        use std::time::Duration;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let temp_dir = TempDir::new().unwrap();
            for checkpoint_after_ops in [0, 1] {
                let mut config = DurableSymbolStoreConfig::new(
                    temp_dir.path().join(checkpoint_after_ops.to_string()),
                );
                config.checkpoint_after_ops = checkpoint_after_ops;
                config.mac_key = Some([0x71; 32]);
                let store = DurableSymbolStore::open(config.clone()).unwrap();
                store.put_object_meta(test_symbol_meta(1)).await.unwrap();
                let object_id = test_object_id(1);
                let before = stored_file_bytes(&config.root_dir);
                let (release, blocker) = occupy_blocking_worker().await;

                let mut first = Box::pin(store.put_symbol(test_symbol(1, 0, 7)));
                assert!(futures_util::poll!(first.as_mut()).is_pending());
                assert!(store.state.try_lock().is_err());
                assert!(store.write_guard.try_lock().is_err());
                assert_eq!(stored_file_bytes(&config.root_dir), before);
                drop(first);

                // Cancellation after admission leaves the disk transaction
                // queued. All runtime work below must still yield rather than
                // blocking this one async thread behind synchronous locks.
                let mut read = Box::pin(store.get_symbol(&object_id, 0));
                let mut meta = Box::pin(store.get_object_meta(&object_id));
                let mut usage = Box::pin(store.storage_used());
                assert!(futures_util::poll!(read.as_mut()).is_pending());
                assert!(futures_util::poll!(meta.as_mut()).is_pending());
                assert!(futures_util::poll!(usage.as_mut()).is_pending());
                let mut cancelled_before_admission =
                    Box::pin(store.put_symbol(test_symbol(1, 2, 9)));
                assert!(futures_util::poll!(cancelled_before_admission.as_mut()).is_pending());
                drop(cancelled_before_admission);
                let mut next = Box::pin(store.put_symbol(test_symbol(1, 1, 8)));
                assert!(futures_util::poll!(next.as_mut()).is_pending());
                tokio::time::timeout(Duration::from_secs(1), tokio::task::yield_now())
                    .await
                    .expect("runtime must remain responsive while disk work waits");

                release.send(()).unwrap();
                blocker.await.unwrap();
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(5), read)
                        .await
                        .unwrap()
                        .unwrap()
                        .data,
                    test_symbol(1, 0, 7).data
                );
                assert_eq!(meta.await.unwrap(), test_symbol_meta(1));
                assert_eq!(
                    usage.await,
                    DurableSymbolState::symbol_size(&test_symbol(1, 0, 7))
                );
                tokio::time::timeout(Duration::from_secs(5), next)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(store.last_seq.load(Ordering::SeqCst), 3);
                let used = store.storage_used().await;
                drop(store);

                let recovered = DurableSymbolStore::open(config).unwrap();
                assert_eq!(recovered.symbol_count(&object_id).await, 2);
                assert_eq!(recovered.storage_used().await, used);
                for (esi, node) in [(0, 7), (1, 8)] {
                    assert_eq!(
                        recovered.get_symbol(&object_id, esi).await.unwrap().data,
                        test_symbol(1, esi, node).data
                    );
                }
                assert!(matches!(
                    recovered.get_symbol(&object_id, 2).await,
                    Err(SymbolStoreError::NotFound { .. })
                ));
            }
        });
    }

    #[test]
    fn cancelled_symbol_work_retains_writer_lock_after_last_handle_drops() {
        use std::time::Duration;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let temp_dir = TempDir::new().unwrap();
            for checkpoint in [false, true] {
                let mut config =
                    DurableSymbolStoreConfig::new(temp_dir.path().join(checkpoint.to_string()));
                config.checkpoint_after_ops = 0;
                config.mac_key = Some([0x72; 32]);
                let store = DurableSymbolStore::open(config.clone()).unwrap();
                store.put_object_meta(test_symbol_meta(1)).await.unwrap();
                if checkpoint {
                    store.put_symbol(test_symbol(1, 0, 7)).await.unwrap();
                }
                let state = Arc::downgrade(&store.state);
                let (release, blocker) = occupy_blocking_worker().await;
                let mut pending = Box::pin(async {
                    if checkpoint {
                        store.checkpoint().await
                    } else {
                        store.put_symbol(test_symbol(1, 0, 7)).await
                    }
                });
                assert!(futures_util::poll!(pending.as_mut()).is_pending());
                drop(pending);
                drop(store);
                assert!(matches!(
                    DurableSymbolStore::open(config.clone()),
                    Err(SymbolStoreError::Io(reason)) if reason.contains("exclusive")
                ));
                let retained = state
                    .upgrade()
                    .expect("admitted worker owns state and OS lock");
                assert!(retained.try_lock().is_err());

                release.send(()).unwrap();
                blocker.await.unwrap();
                let completed = tokio::time::timeout(Duration::from_secs(5), retained.lock())
                    .await
                    .unwrap();
                assert_eq!(completed.objects[&test_object_id(1)].symbols.len(), 1);
                drop(completed);
                drop(retained);
                // Acquiring the state lock can precede the disk worker's last
                // Arc drop. Wait for real ownership release before reopening.
                let recovered = tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        match DurableSymbolStore::open(config.clone()) {
                            Ok(store) => break store,
                            Err(SymbolStoreError::Io(reason)) if reason.contains("exclusive") => {
                                tokio::task::yield_now().await;
                            }
                            Err(error) => panic!("reopen after symbol worker failed: {error}"),
                        }
                    }
                })
                .await
                .unwrap();
                assert_eq!(recovered.last_seq.load(Ordering::SeqCst), 2);
                assert_eq!(
                    recovered
                        .get_symbol(&test_object_id(1), 0)
                        .await
                        .unwrap()
                        .data,
                    test_symbol(1, 0, 7).data
                );
                if checkpoint {
                    assert!(recovered.snapshot_path.is_file());
                    assert!(fs::read(&recovered.wal_path).unwrap().is_empty());
                }
            }
        });
    }

    #[tokio::test]
    async fn symbol_writer_contender_cannot_repair_an_active_wal() {
        let temp_dir = TempDir::new().unwrap();
        let mut config = DurableSymbolStoreConfig::new(temp_dir.path());
        config.checkpoint_after_ops = 0;
        let writer = DurableSymbolStore::open(config.clone()).unwrap();
        writer.put_object_meta(test_symbol_meta(1)).await.unwrap();
        writer.put_symbol(test_symbol(1, 0, 7)).await.unwrap();
        let wal_path = temp_dir.path().join("symbols.wal.jsonl");
        let committed = fs::read(&wal_path).unwrap();
        let mut wal = OpenOptions::new().append(true).open(&wal_path).unwrap();
        wal.write_all(br#"{"version":1,"seq":3"#).unwrap();
        wal.sync_all().unwrap();
        drop(wal);
        let unfinished = fs::read(&wal_path).unwrap();

        assert!(matches!(
            DurableSymbolStore::open(config.clone()),
            Err(SymbolStoreError::Io(reason)) if reason.contains("exclusive")
        ));
        assert_eq!(fs::read(&wal_path).unwrap(), unfinished);
        drop(writer);
        let reopened = DurableSymbolStore::open(config).unwrap();
        assert_eq!(fs::read(&wal_path).unwrap(), committed);
        assert_eq!(reopened.symbol_count(&test_object_id(1)).await, 1);
    }

    #[test]
    fn symbol_writer_ownership_is_enforced_across_processes() {
        const CHILD_STORE: &str = "FCP_SYMBOL_WRITER_LOCK_TEST_DIR";
        if let Some(root) = std::env::var_os(CHILD_STORE) {
            assert!(matches!(
                DurableSymbolStore::open(DurableSymbolStoreConfig::new(root)),
                Err(SymbolStoreError::Io(reason)) if reason.contains("exclusive")
            ));
            return;
        }

        let temp_dir = TempDir::new().unwrap();
        let _writer =
            DurableSymbolStore::open(DurableSymbolStoreConfig::new(temp_dir.path())).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "durable::tests::symbol_writer_ownership_is_enforced_across_processes",
                "--nocapture",
            ])
            .env(CHILD_STORE, temp_dir.path())
            .output()
            .unwrap();
        assert!(output.status.success(), "child failed: {output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }

    #[cfg(unix)]
    #[test]
    fn symbol_writer_lock_rejects_symlinks_without_touching_the_target() {
        let temp_dir = TempDir::new().unwrap();
        let target = temp_dir.path().join("preserved");
        fs::write(&target, b"preserve").unwrap();
        std::os::unix::fs::symlink(&target, temp_dir.path().join("symbols.writer.lock")).unwrap();
        assert!(DurableSymbolStore::open(DurableSymbolStoreConfig::new(temp_dir.path())).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"preserve");
    }

    #[tokio::test]
    async fn cancelled_object_put_finishes_before_reads_and_later_writes() {
        use std::time::Duration;

        let temp_dir = TempDir::new().expect("temp dir");
        for checkpoint_after_ops in [0, 1] {
            let mut config = DurableObjectStoreConfig::new(
                temp_dir.path().join(checkpoint_after_ops.to_string()),
            );
            config.checkpoint_after_ops = checkpoint_after_ops;
            config.mac_key = Some([0x39; 32]);
            let (entered, started) = tokio::sync::oneshot::channel();
            let (release, resume) = std::sync::mpsc::channel();
            let store = Arc::new(
                DurableObjectStore::open_with_verifier(
                    config.clone(),
                    Some(Arc::new(PausedFirstVerification {
                        entered: ParkingMutex::new(Some(entered)),
                        resume: ParkingMutex::new(resume),
                    })),
                )
                .expect("open store"),
            );
            let first_store = Arc::clone(&store);
            let waiter = tokio::spawn(async move { first_store.put(test_object(1)).await });
            tokio::time::timeout(Duration::from_secs(5), started)
                .await
                .expect("write must be admitted")
                .expect("writer started");
            waiter.abort();
            assert!(
                tokio::time::timeout(Duration::from_secs(5), waiter)
                    .await
                    .expect("caller cancellation must not wait for disk work")
                    .unwrap_err()
                    .is_cancelled()
            );

            let first_id = test_object_id(1);
            let mut read = Box::pin(store.get(&first_id));
            assert!(futures_util::poll!(read.as_mut()).is_pending());
            let mut next = Box::pin(store.put(test_object(2)));
            assert!(futures_util::poll!(next.as_mut()).is_pending());

            release.send(()).expect("release disk worker");
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), read)
                    .await
                    .expect("reader follows admitted write")
                    .expect("first object committed")
                    .body,
                test_object(1).body
            );
            tokio::time::timeout(Duration::from_secs(5), next)
                .await
                .expect("later writer can proceed")
                .expect("second object committed");
            assert_eq!(store.last_seq.load(Ordering::SeqCst), 2);
            let used = store.storage_used().await;
            drop(store);

            let reopened = DurableObjectStore::open(config).expect("reopen store");
            assert_eq!(
                reopened.get(&first_id).await.unwrap().body,
                test_object(1).body
            );
            assert_eq!(
                reopened.get(&test_object_id(2)).await.unwrap().body,
                test_object(2).body
            );
            assert_eq!(reopened.storage_used().await, used);
            assert_eq!(reopened.list_zone(&test_zone()).await.len(), 2);
        }
    }

    #[tokio::test]
    async fn failed_object_wal_append_fences_mutations_and_checkpoint_until_reopen() {
        let temp_dir = TempDir::new().expect("temp dir");
        let mut config = DurableObjectStoreConfig::new(temp_dir.path().join("objects"));
        config.checkpoint_after_ops = 0;
        config.mac_key = Some([0x47; 32]);
        let store = DurableObjectStore::open(config.clone()).expect("open store");
        store.put(test_object(1)).await.unwrap();

        let wal_before = fs::read(&store.wal_path).expect("read committed WAL");
        let parked_wal = config.root_dir.join("saved.wal.jsonl");
        fs::rename(&store.wal_path, &parked_wal).expect("preserve committed WAL");
        fs::create_dir(&store.wal_path).expect("make WAL path unwritable");
        assert!(matches!(
            store.put(test_object(2)).await,
            Err(ObjectStoreError::Io(_))
        ));
        assert_eq!(store.last_seq.load(Ordering::SeqCst), 1);

        // Restoring the path does not establish whether a failed append wrote
        // a complete or partial record. Only replay may clear the write fence.
        fs::rename(&store.wal_path, config.root_dir.join("blocked-wal-path"))
            .expect("preserve blocking directory");
        fs::rename(&parked_wal, &store.wal_path).expect("restore WAL path");
        for result in [
            store.put(test_object(2)).await,
            store.delete(&test_object_id(1)).await,
            store
                .set_retention(&test_object_id(1), RetentionClass::Ephemeral)
                .await,
            store.checkpoint().await,
        ] {
            assert!(
                matches!(result, Err(ObjectStoreError::Io(reason)) if reason.contains("requires recovery"))
            );
        }
        assert_eq!(fs::read(&store.wal_path).unwrap(), wal_before);
        assert_eq!(
            store.get(&test_object_id(1)).await.unwrap().body,
            test_object(1).body
        );
        drop(store);

        let reopened = DurableObjectStore::open(config.clone()).expect("recover WAL");
        reopened
            .put(test_object(2))
            .await
            .expect("write after recovery");
        reopened
            .checkpoint()
            .await
            .expect("checkpoint after recovery");
        drop(reopened);
        let recovered = DurableObjectStore::open(config).expect("recover checkpoint");
        assert_eq!(recovered.list_zone(&test_zone()).await.len(), 2);
    }

    #[tokio::test]
    async fn object_validation_rejection_does_not_fence_later_writes() {
        let temp_dir = TempDir::new().expect("temp dir");
        let store = DurableObjectStore::open(DurableObjectStoreConfig::new(temp_dir.path()))
            .expect("open store");
        store.put(test_object(1)).await.unwrap();
        assert!(matches!(
            store.put(test_object(1)).await,
            Err(ObjectStoreError::AlreadyExists(_))
        ));
        assert!(matches!(
            store.delete(&test_object_id(9)).await,
            Err(ObjectStoreError::NotFound(_))
        ));
        store
            .put(test_object(2))
            .await
            .expect("valid write after rejection");
        assert_eq!(store.last_seq.load(Ordering::SeqCst), 2);
        assert!(store.state.lock().await.write_fence.is_none());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn failed_symbol_wal_append_fences_all_mutations_and_checkpoint_until_reopen() {
        let temp_dir = TempDir::new().unwrap();
        for mac_key in [None, Some([0x53; 32])] {
            for complete_record in [false, true] {
                let mut config = DurableSymbolStoreConfig::new(
                    temp_dir
                        .path()
                        .join(format!("{}-{complete_record}", mac_key.is_some())),
                );
                config.checkpoint_after_ops = 0;
                config.mac_key = mac_key;
                let store = DurableSymbolStore::open(config.clone()).unwrap();
                store.put_object_meta(test_symbol_meta(1)).await.unwrap();
                store.put_symbol(test_symbol(1, 0, 7)).await.unwrap();
                let committed_wal = fs::read(&store.wal_path).unwrap();
                let committed_usage = store.storage_used().await;

                let parked_wal = config.root_dir.join("saved.wal.jsonl");
                fs::rename(&store.wal_path, &parked_wal).unwrap();
                fs::create_dir(&store.wal_path).unwrap();
                assert!(matches!(
                    store.put_symbol(test_symbol(1, 1, 8)).await,
                    Err(SymbolStoreError::Io(_))
                ));
                assert_eq!(store.last_seq.load(Ordering::SeqCst), 2);

                fs::rename(&store.wal_path, config.root_dir.join("blocked-wal-path")).unwrap();
                fs::rename(&parked_wal, &store.wal_path).unwrap();
                // An append error does not prove whether the record was fully
                // written before a sync failed or only partially written.
                // Exercise both possible on-disk outcomes after the I/O error.
                if complete_record {
                    let uncertain = test_symbol(1, 1, 8);
                    append_wal_record(
                        &store.wal_path,
                        3,
                        &SymbolWalOp::PutSymbol(PersistentStoredSymbol {
                            meta: uncertain.meta,
                            data: uncertain.data.to_vec(),
                        }),
                        config.mac_key.as_ref(),
                        MAX_WAL_RECORD_BYTES,
                    )
                    .unwrap();
                } else {
                    let mut wal = OpenOptions::new()
                        .append(true)
                        .open(&store.wal_path)
                        .unwrap();
                    wal.write_all(br#"{"version":1,"seq":3"#).unwrap();
                    wal.sync_all().unwrap();
                }
                let uncertain_wal = fs::read(&store.wal_path).unwrap();

                for result in [
                    store.put_object_meta(test_symbol_meta(2)).await,
                    store.put_symbol(test_symbol(1, 1, 8)).await,
                    store.delete_symbol(&test_object_id(1), 0).await,
                    store.delete_object(&test_object_id(1)).await,
                    store.checkpoint().await,
                ] {
                    assert!(
                        matches!(result, Err(SymbolStoreError::Io(reason)) if reason.contains("requires recovery"))
                    );
                }
                assert_eq!(fs::read(&store.wal_path).unwrap(), uncertain_wal);
                assert!(!store.snapshot_path.exists());
                assert_eq!(store.last_seq.load(Ordering::SeqCst), 2);
                assert_eq!(store.storage_used().await, committed_usage);
                assert_eq!(store.symbol_count(&test_object_id(1)).await, 1);
                assert_eq!(
                    store.get_symbol(&test_object_id(1), 0).await.unwrap().data,
                    test_symbol(1, 0, 7).data
                );
                drop(store);

                let reopened = DurableSymbolStore::open(config.clone()).unwrap();
                assert_eq!(
                    reopened.symbol_count(&test_object_id(1)).await,
                    if complete_record { 2 } else { 1 }
                );
                assert_eq!(
                    fs::read(&reopened.wal_path).unwrap(),
                    if complete_record {
                        uncertain_wal
                    } else {
                        committed_wal
                    }
                );
                // Retrying the uncertain symbol is safe after either outcome.
                reopened.put_symbol(test_symbol(1, 1, 8)).await.unwrap();
                reopened.put_symbol(test_symbol(1, 2, 9)).await.unwrap();
                reopened.checkpoint().await.unwrap();
                drop(reopened);

                let recovered = DurableSymbolStore::open(config).unwrap();
                assert_eq!(recovered.symbol_count(&test_object_id(1)).await, 3);
                assert_eq!(
                    recovered
                        .get_symbol(&test_object_id(1), 2)
                        .await
                        .unwrap()
                        .data,
                    test_symbol(1, 2, 9).data
                );
            }
        }
    }

    #[tokio::test]
    async fn symbol_validation_and_checkpoint_errors_do_not_fence_later_writes() {
        let temp_dir = TempDir::new().unwrap();
        let mut config = DurableSymbolStoreConfig::new(temp_dir.path());
        config.checkpoint_after_ops = 0;
        let store = DurableSymbolStore::open(config.clone()).unwrap();
        store.put_object_meta(test_symbol_meta(1)).await.unwrap();
        store.put_symbol(test_symbol(1, 0, 7)).await.unwrap();
        let mut conflicting = test_symbol(1, 0, 7);
        conflicting.data = Bytes::from(vec![0x99; 128]);
        assert!(matches!(
            store.put_symbol(conflicting).await,
            Err(SymbolStoreError::InvalidSymbol { .. })
        ));
        assert!(matches!(
            store.delete_object(&test_object_id(9)).await,
            Err(SymbolStoreError::ObjectNotFound(_))
        ));
        let wal_before = fs::read(&store.wal_path).unwrap();
        fs::create_dir(&store.snapshot_path).unwrap();
        assert!(store.checkpoint().await.is_err());
        assert_eq!(fs::read(&store.wal_path).unwrap(), wal_before);
        fs::rename(
            &store.snapshot_path,
            temp_dir.path().join("blocked-snapshot-path"),
        )
        .unwrap();

        store.put_symbol(test_symbol(1, 1, 8)).await.unwrap();
        assert_eq!(store.last_seq.load(Ordering::SeqCst), 3);
        assert!(store.state.lock().await.write_fence.is_none());
        store.checkpoint().await.unwrap();
        drop(store);
        let reopened = DurableSymbolStore::open(config).unwrap();
        assert_eq!(reopened.symbol_count(&test_object_id(1)).await, 2);
    }

    #[tokio::test]
    async fn symbol_sequence_exhaustion_preserves_wal_and_checkpoint_head() {
        let temp_dir = TempDir::new().unwrap();
        for checkpoint_after_ops in [0, 1] {
            let mut config = DurableSymbolStoreConfig::new(
                temp_dir.path().join(checkpoint_after_ops.to_string()),
            );
            config.checkpoint_after_ops = checkpoint_after_ops;
            config.mac_key = Some([0x61; 32]);
            fs::create_dir_all(&config.root_dir).unwrap();
            let snapshot_path = config.root_dir.join("symbols.snapshot.json");
            let initial = test_symbol(1, 0, 7);
            write_snapshot(
                &snapshot_path,
                u64::MAX - 1,
                &SymbolSnapshot {
                    objects: vec![SymbolSnapshotEntry {
                        meta: test_symbol_meta(1),
                        symbols: vec![PersistentStoredSymbol {
                            meta: initial.meta,
                            data: initial.data.to_vec(),
                        }],
                    }],
                },
                config.mac_key.as_ref(),
                MAX_SNAPSHOT_BYTES,
            )
            .unwrap();

            let store = DurableSymbolStore::open(config.clone()).unwrap();
            store.put_symbol(test_symbol(1, 1, 8)).await.unwrap();
            let before = stored_file_bytes(&config.root_dir);
            for result in [
                store.put_object_meta(test_symbol_meta(2)).await,
                store.put_symbol(test_symbol(1, 2, 9)).await,
                store.delete_symbol(&test_object_id(1), 0).await,
                store.delete_object(&test_object_id(1)).await,
            ] {
                assert!(
                    matches!(result, Err(SymbolStoreError::Io(reason)) if reason.contains("sequence is exhausted"))
                );
            }
            assert_eq!(stored_file_bytes(&config.root_dir), before);
            assert_eq!(store.symbol_count(&test_object_id(1)).await, 2);
            drop(store);

            // Recover the final legal sequence from either the WAL or an
            // automatic checkpoint, then checkpoint that exact head again.
            for _ in 0..2 {
                let reopened = DurableSymbolStore::open(config.clone()).unwrap();
                assert_eq!(reopened.symbol_count(&test_object_id(1)).await, 2);
                reopened.checkpoint().await.unwrap();
                let (_, last_seq) = read_snapshot::<SymbolSnapshot>(
                    &snapshot_path,
                    config.mac_key.as_ref(),
                    false,
                    MAX_SNAPSHOT_BYTES,
                    &mut None,
                )
                .unwrap()
                .unwrap();
                assert_eq!(last_seq, u64::MAX);
                assert!(fs::read(&reopened.wal_path).unwrap().is_empty());
                assert!(matches!(
                    reopened.put_symbol(test_symbol(1, 2, 9)).await,
                    Err(SymbolStoreError::Io(reason)) if reason.contains("sequence is exhausted")
                ));
                let reader = DurableSymbolStore::open_read_only(config.clone()).unwrap();
                assert_eq!(reader.symbol_count(&test_object_id(1)).await, 2);
            }
        }
    }

    #[tokio::test]
    async fn object_sequence_exhaustion_preserves_wal_and_checkpoint_head() {
        let temp_dir = TempDir::new().unwrap();
        for checkpoint_after_ops in [0, 1] {
            let mut config = DurableObjectStoreConfig::new(
                temp_dir.path().join(checkpoint_after_ops.to_string()),
            );
            config.checkpoint_after_ops = checkpoint_after_ops;
            config.mac_key = Some([0x62; 32]);
            fs::create_dir_all(&config.root_dir).unwrap();
            let snapshot_path = config.root_dir.join("objects.snapshot.json");
            write_snapshot(
                &snapshot_path,
                u64::MAX - 1,
                &ObjectSnapshot {
                    objects: vec![test_object(1)],
                },
                config.mac_key.as_ref(),
                MAX_SNAPSHOT_BYTES,
            )
            .unwrap();

            let store = DurableObjectStore::open(config.clone()).unwrap();
            store.put(test_object(2)).await.unwrap();
            let before = stored_file_bytes(&config.root_dir);
            for result in [
                store.put(test_object(3)).await,
                store.delete(&test_object_id(1)).await,
                store
                    .set_retention(&test_object_id(1), RetentionClass::Ephemeral)
                    .await,
            ] {
                assert!(
                    matches!(result, Err(ObjectStoreError::Io(reason)) if reason.contains("sequence is exhausted"))
                );
            }
            assert_eq!(stored_file_bytes(&config.root_dir), before);
            assert_eq!(store.list_zone(&test_zone()).await.len(), 2);
            drop(store);

            for _ in 0..2 {
                let reopened = DurableObjectStore::open(config.clone()).unwrap();
                assert_eq!(reopened.list_zone(&test_zone()).await.len(), 2);
                reopened.checkpoint().await.unwrap();
                let (_, last_seq) = read_snapshot::<ObjectSnapshot>(
                    &snapshot_path,
                    config.mac_key.as_ref(),
                    false,
                    MAX_SNAPSHOT_BYTES,
                    &mut None,
                )
                .unwrap()
                .unwrap();
                assert_eq!(last_seq, u64::MAX);
                assert!(fs::read(&reopened.wal_path).unwrap().is_empty());
                assert!(matches!(
                    reopened.put(test_object(3)).await,
                    Err(ObjectStoreError::Io(reason)) if reason.contains("sequence is exhausted")
                ));
                let reader = DurableObjectStore::open_read_only(config.clone()).unwrap();
                assert_eq!(reader.list_zone(&test_zone()).await.len(), 2);
            }
        }
    }

    #[tokio::test]
    async fn symbol_checkpoint_counter_saturates_and_still_compacts() {
        let temp_dir = TempDir::new().unwrap();
        let mut config = DurableSymbolStoreConfig::new(temp_dir.path());
        config.checkpoint_after_ops = u64::MAX;
        let store = DurableSymbolStore::open(config.clone()).unwrap();
        store.ops_since_checkpoint.store(u64::MAX, Ordering::SeqCst);
        store.put_object_meta(test_symbol_meta(1)).await.unwrap();
        assert_eq!(store.ops_since_checkpoint.load(Ordering::SeqCst), 0);
        assert!(fs::read(&store.wal_path).unwrap().is_empty());
        drop(store);
        let reopened = DurableSymbolStore::open(config).unwrap();
        assert_eq!(
            reopened.get_object_meta(&test_object_id(1)).await.unwrap(),
            test_symbol_meta(1)
        );
    }

    #[fcp_async_core::runtime::test]
    async fn durable_object_store_recovers_after_restart() {
        let temp_dir = TempDir::new().expect("temp dir");
        let mut config = DurableObjectStoreConfig::new(temp_dir.path().join("objects"));
        config.checkpoint_after_ops = 64;

        let store = DurableObjectStore::open(config.clone()).expect("open store");
        let object_id = test_object_id(1);
        store.put(test_object(1)).await.expect("put object");
        store
            .set_retention(&object_id, RetentionClass::Lease { expires_at: 777 })
            .await
            .expect("set retention");
        store.put(test_object(2)).await.expect("put second object");
        store
            .delete(&test_object_id(2))
            .await
            .expect("delete second object");
        drop(store);

        let reopened = DurableObjectStore::open(config).expect("reopen store");
        let recovered = reopened.get(&object_id).await.expect("get recovered");
        assert_eq!(recovered.body, test_object(1).body);
        assert!(matches!(
            recovered.storage.retention,
            RetentionClass::Lease { expires_at: 777 }
        ));
        assert!(matches!(
            reopened.get(&test_object_id(2)).await,
            Err(ObjectStoreError::NotFound(_))
        ));
    }

    #[fcp_async_core::runtime::test]
    async fn durable_object_store_snapshot_reload_does_not_double_count_used_bytes() {
        // Regression: `from_snapshot` charged each object's size once manually
        // AND again via `insert_loaded`, so `used_bytes` recovered as 2× actual
        // after a restart that went through a checkpoint — silently halving the
        // usable quota. `checkpoint_after_ops = 1` forces the snapshot recovery
        // path (from_snapshot) rather than WAL replay.
        let temp_dir = TempDir::new().expect("temp dir");
        let mut config = DurableObjectStoreConfig::new(temp_dir.path().join("objects"));
        config.checkpoint_after_ops = 1;

        let store = DurableObjectStore::open(config.clone()).expect("open store");
        store.put(test_object(1)).await.expect("put object 1");
        store.put(test_object(2)).await.expect("put object 2");
        let used_before = store.storage_used().await;
        assert!(used_before > 0, "sanity: stored objects consume bytes");
        drop(store);

        // Recovery must go through the snapshot, not WAL replay.
        let snapshot_path = config.root_dir.join("objects.snapshot.json");
        assert!(
            snapshot_path.exists(),
            "snapshot should exist so recovery uses from_snapshot"
        );

        let reopened = DurableObjectStore::open(config).expect("reopen store");
        assert_eq!(
            reopened.storage_used().await,
            used_before,
            "snapshot recovery must not double-count used_bytes"
        );
    }

    #[fcp_async_core::runtime::test]
    async fn durable_object_store_counts_canonical_header_in_quota() {
        // Durable quota accounting must mirror MemoryObjectStore. The old
        // body-plus-512 estimate let tiny-body objects with large ref lists
        // bypass max_bytes by moving their cost into the canonical header.
        let temp_dir = TempDir::new().expect("temp dir");
        let mut header_heavy = test_object(9);
        header_heavy.body.clear();
        header_heavy.header.refs = (0_u8..=u8::MAX)
            .cycle()
            .take(512)
            .map(|seed| ObjectId::from_bytes([seed; 32]))
            .collect();

        let actual_size = DurableObjectState::object_size(&header_heavy);
        assert!(
            actual_size > 4_096,
            "canonical header-heavy object must cost > 4 KiB, got {actual_size}"
        );

        #[allow(clippy::cast_possible_truncation)]
        let old_estimate = header_heavy.body.len() as u64 + 512;
        assert!(
            actual_size > old_estimate * 8,
            "canonical accounting must dominate the old 512-byte estimate; actual={actual_size} old={old_estimate}"
        );

        let mut rejected_config = DurableObjectStoreConfig::new(temp_dir.path().join("reject"));
        rejected_config.max_bytes = actual_size - 1;
        let rejected_store = DurableObjectStore::open(rejected_config).expect("open reject store");
        let result = rejected_store.put(header_heavy.clone()).await;
        assert!(
            matches!(result, Err(ObjectStoreError::QuotaExceeded { .. })),
            "header-heavy object must be rejected when quota < canonical cost, got {result:?}"
        );

        let mut exact_config = DurableObjectStoreConfig::new(temp_dir.path().join("exact"));
        exact_config.max_bytes = actual_size;
        let exact_store = DurableObjectStore::open(exact_config).expect("open exact store");
        exact_store
            .put(header_heavy)
            .await
            .expect("exact-fit quota must accept the object");
    }

    #[fcp_async_core::runtime::test]
    async fn wal_replay_rejects_oversized_object_body() {
        // Regression for flywheel_connectors-4g0qr: WAL replay used to call
        // `apply_loaded_mutation` directly without `validate_mutation`, so
        // a forged WAL record with `body.len() > MAX_CANONICAL_OBJECT_BYTES`
        // would be admitted into the in-memory map. After the fix,
        // recovery must reject the forged record (the WAL is then truncated
        // by the surrounding torn-WAL handling).
        use std::io::Write;

        let temp_dir = TempDir::new().expect("temp dir");
        let mut config = DurableObjectStoreConfig::new(temp_dir.path());
        config.max_bytes = u64::MAX;

        // 1) Open + put a legitimate object so we have a valid WAL prefix.
        let store = DurableObjectStore::open(config.clone()).expect("open store");
        store.put(test_object(1)).await.expect("put legit object");
        drop(store);

        // 2) Construct a forged StoredObject whose body exceeds the
        //    canonical-bytes cap. `validate_structure` must reject this.
        let mut forged = test_object(2);
        forged.body = vec![0u8; fcp_cbor::MAX_CANONICAL_OBJECT_BYTES + 1];
        assert!(
            forged.validate_structure().is_err(),
            "structural check must reject oversized body"
        );

        // 3) Append the forged record to the object WAL with the correct
        //    checksum so the bytes-on-disk look authentic.
        let wal_path = temp_dir.path().join("objects.wal.jsonl");
        let op = ObjectWalOp::Put(Box::new(forged));
        let checksum =
            checksum_json(&(WAL_VERSION_V1, 2u64, &op)).expect("compute forged checksum");
        let envelope = WalEnvelope {
            version: WAL_VERSION_V1,
            seq: 2u64,
            checksum,
            op: &op,
        };
        let mut bytes = serde_json::to_vec(&envelope).expect("serialize forged envelope");
        bytes.push(b'\n');
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open wal");
        file.write_all(&bytes).expect("append forged record");
        drop(file);

        // 4) Reopen. The fix must reject the forged record at recovery.
        match DurableObjectStore::open(config) {
            Ok(store) => {
                // If recovery succeeded (e.g. WAL truncation discarded the
                // bad tail), the forged object MUST NOT be present.
                assert!(
                    matches!(
                        store.get(&test_object_id(2)).await,
                        Err(ObjectStoreError::NotFound(_))
                    ),
                    "forged oversized object must not be recovered"
                );
            }
            Err(ObjectStoreError::Io(msg)) => {
                assert!(
                    msg.contains("invalid object structure"),
                    "expected structural-validation error, got: {msg}"
                );
            }
            Err(other) => panic!("unexpected error during recovery: {other:?}"),
        }
    }

    #[fcp_async_core::runtime::test]
    async fn wal_replay_with_verifier_rejects_forged_object_id() {
        // Regression for flywheel_connectors-4g0qr: a process with
        // WAL write access can append an `ObjectWalOp::Put(StoredObject {
        // object_id: H, header: H', body: B' })` where `(H', B')` are
        // NOT the canonical bytes behind `H`. The WAL checksum covers
        // only the outer `(version, seq, op)` tuple, so the on-disk
        // integrity check accepts the forged bytes. Without the
        // content-id verifier, `load_durable_object_state` would
        // `insert_loaded` the forged record and any subsequent
        // `get(H)` would return attacker-controlled `(H', B')`.
        // With a verifier installed, reopen must fail closed on the
        // forged record.
        use std::io::Write;

        use crate::object_id_verifier::KeyedObjectIdVerifier;
        use fcp_prelude::ObjectIdKey;

        let temp_dir = TempDir::new().expect("temp dir");
        let mut config = DurableObjectStoreConfig::new(temp_dir.path());
        config.max_bytes = u64::MAX;

        // Zone key material the verifier will use.
        let zone = test_zone();
        let zone_key = ObjectIdKey::from_bytes([0xC3u8; 32]);

        // Helper: build a StoredObject whose object_id is the canonical
        // derive_id(header, body, zone_key) — i.e. a record that WOULD
        // verify cleanly if replayed under the matching verifier.
        let genuine = |seed: u8, body: &[u8]| -> StoredObject {
            let header = ObjectHeader {
                encryption_kind: Default::default(),
                schema: test_schema(),
                zone_id: zone.clone(),
                created_at: 100,
                provenance: Provenance::new(zone.clone()),
                refs: vec![],
                foreign_refs: vec![],
                ttl_secs: None,
                placement: None,
            };
            let id = StoredObject::derive_id(&header, body, &zone_key).expect("derive id");
            let _ = seed; // only here to let callers pass distinct bodies
            StoredObject {
                object_id: id,
                header,
                body: body.to_vec(),
                storage: StorageMeta {
                    retention: RetentionClass::Pinned,
                },
            }
        };

        // 1) Open without a verifier and write one legitimate record so
        //    the WAL has a valid seq-1 prefix and the dir layout is
        //    initialized.
        let store = DurableObjectStore::open(config.clone()).expect("open store");
        let legit = genuine(1, b"legit-body");
        store.put(legit.clone()).await.expect("put legit");
        drop(store);

        // 2) Construct a forged WAL record: claim `object_id =
        //    legit.object_id` but ship a different body. A verifier
        //    for `zone_key` will compute `derive_id(header, B',
        //    zone_key)` != `legit.object_id` and reject.
        let mut forged = genuine(2, b"attacker-body");
        let legit_id = legit.object_id;
        forged.object_id = legit_id;

        let wal_path = temp_dir.path().join("objects.wal.jsonl");
        let op = ObjectWalOp::Put(Box::new(forged));
        let checksum =
            checksum_json(&(WAL_VERSION_V1, 2u64, &op)).expect("compute forged checksum");
        let envelope = WalEnvelope {
            version: WAL_VERSION_V1,
            seq: 2u64,
            checksum,
            op: &op,
        };
        let mut bytes = serde_json::to_vec(&envelope).expect("serialize forged envelope");
        bytes.push(b'\n');
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open wal");
        file.write_all(&bytes).expect("append forged record");
        drop(file);

        // 3) Reopen WITH the verifier. Must fail on the forged record.
        let mut verifier = KeyedObjectIdVerifier::default();
        verifier.insert(zone.clone(), zone_key);
        let result =
            DurableObjectStore::open_with_verifier(config.clone(), Some(verifier.into_arc()));
        match result {
            Err(ObjectStoreError::ContentIdMismatch { claimed, computed }) => {
                assert_eq!(claimed, legit_id, "forged record claimed the legit id");
                assert_ne!(
                    computed, legit_id,
                    "computed id over forged body must differ from claimed id"
                );
            }
            Err(ObjectStoreError::AlreadyExists(id)) => {
                // Defense-in-depth: `apply_loaded_mutation` rejects a
                // duplicate id. That path ALSO prevents the forged
                // record from overwriting the legit one, but it is NOT
                // the content-id defense — this branch fails the test
                // to force the verifier to be the detection path.
                panic!(
                    "forged record was caught only by dup-detection ({id}), \
                     verifier did not reject first as expected"
                );
            }
            Err(other) => panic!("unexpected error on recovery: {other:?}"),
            Ok(_) => panic!("forged WAL record was accepted despite verifier"),
        }

        // 4) Sanity: reopen WITHOUT the verifier to confirm the WAL
        //    record really is on disk (i.e., step 2 wrote bytes that
        //    the legacy code path would have admitted). The dup
        //    check still rejects since the legit seq-1 record holds
        //    the id — which is exactly why the bead notes the attack
        //    is more effective when the attacker deletes the
        //    legitimate record or starts from a pristine store.
        let _ = DurableObjectStore::open(config);
    }

    #[test]
    fn read_until_bounded_caps_oversized_record_without_oom() {
        // Regression for flywheel_connectors-yhmwv: WAL recovery used
        // `BufRead::read_until` which has no upper bound on buffer growth.
        // A torn write or adversarial WAL containing a single line larger
        // than `MAX_WAL_RECORD_BYTES` would allocate the entire line into
        // memory before the parse step rejected it. The bounded reader
        // must signal `hit_cap = true` and stop without growing past the
        // cap.
        use std::io::Cursor;

        let cap = 64usize;

        // Case 1: input has a newline within the cap → returns the record
        // and `hit_cap = false`.
        let normal = b"hello\nworld\n".to_vec();
        let mut reader = Cursor::new(normal);
        let mut buf = Vec::new();
        let (n, capped) =
            read_until_bounded(&mut reader, b'\n', &mut buf, cap).expect("read normal");
        assert_eq!(n, 6);
        assert!(!capped);
        assert_eq!(buf, b"hello\n");

        // Case 2: single record larger than cap, no newline within first
        // `cap` bytes → returns `hit_cap = true` and `buf.len() <= cap`.
        let oversized: Vec<u8> = std::iter::repeat_n(b'A', cap * 4).collect();
        let mut reader = Cursor::new(oversized);
        let mut buf = Vec::new();
        let (n, capped) =
            read_until_bounded(&mut reader, b'\n', &mut buf, cap).expect("read oversized");
        assert!(capped, "oversized record must signal hit_cap");
        assert!(
            buf.len() <= cap,
            "buffer must not grow past cap (got {})",
            buf.len()
        );
        assert_eq!(n, buf.len());

        // Case 3: empty input → clean EOF, no cap signal.
        let mut reader = Cursor::new(Vec::<u8>::new());
        let mut buf = Vec::new();
        let (n, capped) =
            read_until_bounded(&mut reader, b'\n', &mut buf, cap).expect("read empty");
        assert_eq!(n, 0);
        assert!(!capped);
        assert!(buf.is_empty());

        // Case 4: record EXACTLY at the cap including the delimiter is
        // accepted as a normal record, not capped.
        let mut exact = vec![b'X'; cap - 1];
        exact.push(b'\n');
        let mut reader = Cursor::new(exact);
        let mut buf = Vec::new();
        let (n, capped) =
            read_until_bounded(&mut reader, b'\n', &mut buf, cap).expect("read exact-cap");
        assert!(!capped, "record exactly at cap must not be flagged");
        assert_eq!(n, cap);
        assert_eq!(buf.len(), cap);
        assert_eq!(buf.last(), Some(&b'\n'));
    }

    #[fcp_async_core::runtime::test]
    async fn durable_object_store_truncates_torn_wal_tail() {
        let temp_dir = TempDir::new().expect("temp dir");
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            let mut config = DurableObjectStoreConfig::new(
                temp_dir
                    .path()
                    .join(format!("objects-{}", mac_key.is_some())),
            );
            config.checkpoint_after_ops = 0;
            config.mac_key = mac_key;

            let store = DurableObjectStore::open(config.clone()).expect("open store");
            store.put(test_object(7)).await.expect("put object");
            drop(store);

            let wal_path = config.root_dir.join("objects.wal.jsonl");
            let committed = fs::read(&wal_path).unwrap();
            let mut wal = OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .expect("open wal");
            wal.write_all(br#"{"version":2,"seq":"broken"#)
                .expect("append torn tail");
            wal.sync_all().expect("sync torn tail");
            drop(wal);

            let before = fs::read(&wal_path).unwrap();
            assert!(DurableObjectStore::open_read_only(config.clone()).is_err());
            assert_eq!(fs::read(&wal_path).unwrap(), before);

            let reopened = DurableObjectStore::open(config.clone()).expect("reopen store");
            assert!(reopened.exists(&test_object_id(7)).await);
            assert_eq!(fs::read(&wal_path).unwrap(), committed);
            reopened.put(test_object(8)).await.unwrap();
            drop(reopened);
            let recovered = DurableObjectStore::open(config).unwrap();
            assert!(recovered.exists(&test_object_id(7)).await);
            assert!(recovered.exists(&test_object_id(8)).await);
        }
    }

    #[fcp_async_core::runtime::test]
    async fn stale_gc_delete_cannot_follow_a_committed_pin_into_the_wal() {
        for checkpoint_after_ops in [0, 1] {
            let dir = TempDir::new().unwrap();
            let mut config = DurableObjectStoreConfig::new(dir.path().join("objects"));
            config.checkpoint_after_ops = checkpoint_after_ops;
            let store = DurableObjectStore::open(config.clone()).unwrap();
            let id = test_object_id(7);
            let mut object = test_object(7);
            object.storage.retention = RetentionClass::Ephemeral;
            store.put(object).await.unwrap();
            let marked = store.gc_generation().unwrap();
            store.ensure_retention(&id, RetentionClass::Pinned).await.unwrap();
            let pinned = store.gc_generation().unwrap();
            assert!(pinned > marked);
            assert_eq!(store.delete_for_gc(&id, marked).await.unwrap(), None);
            assert_eq!(store.gc_generation(), Some(pinned));
            drop(store);

            let reopened = DurableObjectStore::open(config).unwrap();
            assert_eq!(reopened.gc_generation(), Some(pinned));
            assert_eq!(reopened.get_storage_meta(&id).await.unwrap().retention, RetentionClass::Pinned);
        }
    }

    #[fcp_async_core::runtime::test]
    async fn durable_object_store_auto_checkpoint_compacts_wal() {
        let temp_dir = TempDir::new().expect("temp dir");
        let mut config = DurableObjectStoreConfig::new(temp_dir.path().join("objects"));
        config.checkpoint_after_ops = 1;

        let store = DurableObjectStore::open(config.clone()).expect("open store");
        store.put(test_object(3)).await.expect("put object");
        drop(store);

        let snapshot_path = config.root_dir.join("objects.snapshot.json");
        let wal_path = config.root_dir.join("objects.wal.jsonl");
        assert!(
            snapshot_path.exists(),
            "snapshot should exist after checkpoint"
        );
        assert_eq!(
            fs::metadata(&wal_path).expect("wal metadata").len(),
            0,
            "checkpoint should compact wal"
        );

        let reopened = DurableObjectStore::open(config).expect("reopen store");
        assert!(reopened.exists(&test_object_id(3)).await);
    }

    #[fcp_async_core::runtime::test]
    async fn durable_object_store_checkpoint_retries_past_stale_snapshot_temp_file() {
        let temp_dir = TempDir::new().expect("temp dir");
        let mut config = DurableObjectStoreConfig::new(temp_dir.path().join("objects"));
        config.checkpoint_after_ops = 0;

        let store = DurableObjectStore::open(config.clone()).expect("open store");
        let object = test_object(13);
        let object_id = object.object_id;
        store.put(object.clone()).await.expect("put object");

        let snapshot_path = config.root_dir.join("objects.snapshot.json");
        let stale_temp = snapshot_path.with_file_name(format!(
            "objects.snapshot.json.tmp.{}.1",
            std::process::id()
        ));
        fs::write(&stale_temp, b"stale snapshot temp").expect("write stale temp");

        store
            .checkpoint()
            .await
            .expect("checkpoint should ignore orphaned temp file names");
        assert!(
            snapshot_path.exists(),
            "checkpoint should still materialize the durable snapshot"
        );

        drop(store);
        let reopened = DurableObjectStore::open(config).expect("reopen store");
        let recovered = reopened.get(&object_id).await.expect("recover object");
        assert_eq!(recovered.body, object.body);
    }

    #[fcp_async_core::runtime::test]
    async fn durable_symbol_store_rejects_conflicting_esi() {
        // Regression: silent first-write-wins on ESI let a crafted symbol
        // block all later honest writes and permanently deny repair for
        // the target object. Durable validate_mutation + apply_put_symbol
        // must reject bytewise conflicts before touching the WAL.
        let temp_dir = TempDir::new().expect("temp dir");
        let config = DurableSymbolStoreConfig::new(temp_dir.path().join("symbols"));
        let store = DurableSymbolStore::open(config).expect("open symbol store");
        store
            .put_object_meta(test_symbol_meta(9))
            .await
            .expect("put meta");
        let honest = test_symbol(9, 0, 2);
        store.put_symbol(honest.clone()).await.expect("put honest");

        // Idempotent resubmission.
        store
            .put_symbol(honest.clone())
            .await
            .expect("identical resubmission must remain idempotent");

        // Conflict → InvalidSymbol, not silent drop.
        let forged = StoredSymbol {
            meta: honest.meta.clone(),
            data: Bytes::from(vec![0xAA_u8; 128]),
        };
        let result = store.put_symbol(forged).await;
        assert!(
            matches!(&result, Err(SymbolStoreError::InvalidSymbol { reason }) if reason.contains("conflicting")),
            "expected InvalidSymbol with conflicting reason, got {result:?}"
        );

        let fetched = store
            .get_symbol(&test_object_id(9), 0)
            .await
            .expect("fetch honest");
        assert_eq!(fetched.data, honest.data);
    }

    #[fcp_async_core::runtime::test]
    async fn durable_symbol_store_rejects_oversized_source_symbols() {
        let temp_dir = TempDir::new().expect("temp dir");
        let config = DurableSymbolStoreConfig::new(temp_dir.path().join("symbols"));
        let store = DurableSymbolStore::open(config).expect("open symbol store");

        let mut poisoned = test_symbol_meta(12);
        poisoned.source_symbols = u32::MAX;
        let result = store.put_object_meta(poisoned).await;
        assert!(
            matches!(result, Err(SymbolStoreError::InvalidSymbol { .. })),
            "durable meta writes must reject oversized source_symbols before allocation, got {result:?}"
        );

        let mut zero = test_symbol_meta(13);
        zero.source_symbols = 0;
        let result = store.put_object_meta(zero).await;
        assert!(
            matches!(result, Err(SymbolStoreError::InvalidSymbol { .. })),
            "durable meta writes must reject zero source_symbols, got {result:?}"
        );

        assert!(
            store.list_zone(&test_zone()).await.is_empty(),
            "rejected metadata must not create durable symbol objects"
        );
    }

    #[fcp_async_core::runtime::test]
    async fn durable_symbol_metadata_rejection_preserves_wal_and_honest_coverage() {
        let directory = TempDir::new().unwrap();
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            let mut config =
                DurableSymbolStoreConfig::new(directory.path().join(mac_key.is_some().to_string()));
            config.mac_key = mac_key;
            config.checkpoint_after_ops = 0;
            let store = DurableSymbolStore::open(config.clone()).unwrap();
            store.put_object_meta(test_symbol_meta(1)).await.unwrap();
            store.put_symbol(test_symbol(1, 0, 7)).await.unwrap();
            let before = stored_file_bytes(&config.root_dir);
            let used = store.storage_used().await;
            let last_seq = store.last_seq.load(Ordering::SeqCst);

            let corruptions: [fn(&mut ObjectSymbolMeta); 7] = [
                |meta| meta.source_symbols = 1,
                |meta| meta.oti.symbol_size = 0,
                |meta| meta.oti.transfer_length = 0,
                |meta| meta.oti.transfer_length = u64::MAX,
                |meta| meta.oti.source_blocks = 2,
                |meta| meta.oti.sub_blocks = 2,
                |meta| meta.oti.alignment = 4,
            ];
            for corrupt in corruptions {
                let mut invalid = test_symbol_meta(2);
                corrupt(&mut invalid);
                assert!(matches!(
                    store.put_object_meta(invalid).await,
                    Err(SymbolStoreError::InvalidSymbol { .. })
                ));
                assert_eq!(stored_file_bytes(&config.root_dir), before);
                assert_eq!(store.storage_used().await, used);
                assert_eq!(store.last_seq.load(Ordering::SeqCst), last_seq);
                assert!(store.state.lock().await.write_fence.is_none());
                assert!(matches!(
                    store.get_object_meta(&test_object_id(2)).await,
                    Err(SymbolStoreError::ObjectNotFound(_))
                ));
                assert!(!store.can_reconstruct(&test_object_id(2)).await);
            }

            // Bad announcements must neither fence legitimate writes nor
            // make one retained symbol satisfy the actual four-symbol block.
            assert!(!store.can_reconstruct(&test_object_id(1)).await);
            for esi in 1..4 {
                store.put_symbol(test_symbol(1, esi, 7)).await.unwrap();
            }
            assert!(store.can_reconstruct(&test_object_id(1)).await);
            store.checkpoint().await.unwrap();
            drop(store);
            let recovered = DurableSymbolStore::open(config).unwrap();
            assert!(recovered.can_reconstruct(&test_object_id(1)).await);
            assert!(!recovered.can_reconstruct(&test_object_id(2)).await);
        }
    }

    #[test]
    fn durable_symbol_recovery_rejects_authenticated_inconsistent_metadata_without_changes() {
        let directory = TempDir::new().unwrap();
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            for checkpointed in [false, true] {
                let corruptions: [fn(&mut ObjectSymbolMeta); 7] = [
                    |meta| meta.source_symbols = 1,
                    |meta| meta.oti.symbol_size = 0,
                    |meta| meta.oti.transfer_length = 0,
                    |meta| meta.oti.transfer_length = u64::MAX,
                    |meta| meta.oti.source_blocks = 2,
                    |meta| meta.oti.sub_blocks = 2,
                    |meta| meta.oti.alignment = 4,
                ];
                for (index, corrupt) in corruptions.into_iter().enumerate() {
                    let mut config = DurableSymbolStoreConfig::new(
                        directory
                            .path()
                            .join(format!("{}-{checkpointed}-{index}", mac_key.is_some())),
                    );
                    config.mac_key = mac_key;
                    config.checkpoint_after_ops = 0;
                    // Create the normal writer lock before capturing unchanged
                    // files, so both observation and writable recovery are tested.
                    drop(DurableSymbolStore::open(config.clone()).unwrap());
                    let mut invalid = test_symbol_meta(1);
                    corrupt(&mut invalid);
                    if checkpointed {
                        let snapshot = SymbolSnapshot {
                            objects: vec![SymbolSnapshotEntry {
                                meta: invalid,
                                symbols: Vec::new(),
                            }],
                        };
                        fs::write(
                            config.root_dir.join("symbols.snapshot.json"),
                            snapshot_fixture_bytes(1, &snapshot, mac_key.as_ref()),
                        )
                        .unwrap();
                    } else {
                        let mut wal = wal_fixture_bytes(
                            1,
                            &SymbolWalOp::PutObjectMeta(invalid),
                            mac_key.as_ref(),
                        );
                        // A malformed but correctly authenticated record must
                        // not be repaired away along with an incomplete tail.
                        wal.extend_from_slice(b"{");
                        fs::write(config.root_dir.join("symbols.wal.jsonl"), wal).unwrap();
                    }
                    let before = stored_file_bytes(&config.root_dir);
                    for access in [DurableAccess::ReadOnly, DurableAccess::ReadWrite] {
                        assert!(matches!(
                            DurableSymbolStore::open_with_access(config.clone(), access),
                            Err(SymbolStoreError::InvalidSymbol { .. })
                        ));
                        assert_eq!(stored_file_bytes(&config.root_dir), before);
                    }
                }
            }
        }
    }

    #[fcp_async_core::runtime::test]
    async fn durable_symbol_store_rejects_invalid_snapshot_source_symbols() {
        let temp_dir = TempDir::new().expect("temp dir");
        let config = DurableSymbolStoreConfig::new(temp_dir.path().join("symbols"));
        fs::create_dir_all(&config.root_dir).expect("create root dir");
        let snapshot_path = config.root_dir.join("symbols.snapshot.json");

        let mut invalid_meta = test_symbol_meta(14);
        invalid_meta.source_symbols = 0;
        let snapshot = SymbolSnapshot {
            objects: vec![SymbolSnapshotEntry {
                meta: invalid_meta,
                symbols: Vec::new(),
            }],
        };
        write_snapshot(&snapshot_path, 1, &snapshot, None, MAX_SNAPSHOT_BYTES)
            .expect("write invalid snapshot");

        match DurableSymbolStore::open(config) {
            Err(SymbolStoreError::InvalidSymbol { .. }) => {}
            Err(other) => {
                panic!("expected InvalidSymbol for invalid source_symbols, got {other:?}")
            }
            Ok(_) => panic!("expected recovery to reject invalid source_symbols"),
        }
    }

    #[fcp_async_core::runtime::test]
    async fn durable_symbol_store_rejects_semantically_invalid_wal_on_recovery() {
        let temp_dir = TempDir::new().expect("temp dir");
        let mut config = DurableSymbolStoreConfig::new(temp_dir.path().join("symbols"));
        config.checkpoint_after_ops = 0;

        let store = DurableSymbolStore::open(config.clone()).expect("open symbol store");
        store
            .put_object_meta(test_symbol_meta(10))
            .await
            .expect("put meta");
        drop(store);

        let wal_path = config.root_dir.join("symbols.wal.jsonl");
        let forged = PersistentStoredSymbol {
            meta: test_symbol(10, 0, 5).meta,
            data: vec![0xAB; 7],
        };
        append_wal_record(
            &wal_path,
            2,
            &SymbolWalOp::PutSymbol(forged),
            None,
            MAX_WAL_RECORD_BYTES,
        )
        .expect("append wal");

        match DurableSymbolStore::open(config) {
            Err(SymbolStoreError::InvalidSymbol { reason }) => {
                assert!(
                    reason.contains("Symbol size mismatch"),
                    "expected size mismatch, got {reason}"
                );
            }
            Err(other) => panic!("expected InvalidSymbol, got {other:?}"),
            Ok(_) => panic!("expected reopen to fail on invalid replayed symbol"),
        }
    }

    #[fcp_async_core::runtime::test]
    async fn durable_symbol_store_open_scrubs_invalid_snapshot_symbols_before_quota_checks() {
        let temp_dir = TempDir::new().expect("temp dir");
        let mut config = DurableSymbolStoreConfig::new(temp_dir.path().join("symbols"));
        config.max_bytes = object_metadata_size(&test_symbol_meta(11)) + 256;
        config.checkpoint_after_ops = 0;

        fs::create_dir_all(&config.root_dir).expect("create root dir");
        let snapshot_path = config.root_dir.join("symbols.snapshot.json");
        let wal_path = config.root_dir.join("symbols.wal.jsonl");
        clear_wal(&wal_path).expect("clear wal");

        let object_meta = test_symbol_meta(11);
        let invalid_symbol = PersistentStoredSymbol {
            meta: SymbolMeta {
                object_id: object_meta.object_id,
                esi: 0,
                zone_id: object_meta.zone_id.clone(),
                source_node: Some(7),
                stored_at: 100,
            },
            data: vec![0xCD; 200],
        };
        let snapshot = SymbolSnapshot {
            objects: vec![SymbolSnapshotEntry {
                meta: object_meta,
                symbols: vec![invalid_symbol],
            }],
        };
        write_snapshot(&snapshot_path, 0, &snapshot, None, MAX_SNAPSHOT_BYTES)
            .expect("write snapshot");

        let reopened = DurableSymbolStore::open(config).expect("open symbol store");
        assert_eq!(
            reopened.storage_used().await,
            object_metadata_size(&test_symbol_meta(11)),
            "invalid snapshot symbol should be scrubbed"
        );

        reopened
            .put_symbol(test_symbol(11, 0, 7))
            .await
            .expect("honest symbol should fit once invalid bytes are scrubbed");
        assert_eq!(reopened.symbol_count(&test_object_id(11)).await, 1);
    }

    #[test]
    fn durable_symbol_state_scrub_repairs_used_bytes_in_same_lock_scope() {
        let meta = test_symbol_meta(12);
        let valid = test_symbol(12, 0, 9);
        let valid_size = DurableSymbolState::symbol_size(&valid);

        let mut state = DurableSymbolState::default();
        state
            .apply_put_object_meta(meta.clone())
            .expect("object meta should load");
        state
            .apply_put_symbol(PersistentStoredSymbol {
                meta: valid.meta.clone(),
                data: valid.data.to_vec(),
            })
            .expect("valid symbol should load");

        let corrupt = StoredSymbol {
            meta: SymbolMeta {
                object_id: meta.object_id,
                esi: 99,
                zone_id: meta.zone_id.clone(),
                source_node: Some(99),
                stored_at: 99,
            },
            data: Bytes::from(vec![0xAB; usize::from(meta.oti.symbol_size) - 1]),
        };
        let corrupt_size = DurableSymbolState::symbol_size(&corrupt);
        state.used_bytes = state.used_bytes.saturating_add(corrupt_size);
        state
            .objects
            .get_mut(&meta.object_id)
            .expect("object must exist")
            .symbols
            .insert(corrupt.meta.esi, corrupt);

        assert_eq!(
            state.used_bytes,
            object_metadata_size(&meta) + valid_size + corrupt_size,
            "setup should include the invalid symbol in used_bytes"
        );

        assert!(
            state.scrub_object_if_present(&meta.object_id),
            "object should still be present"
        );
        assert_eq!(
            state.used_bytes,
            object_metadata_size(&meta) + valid_size,
            "scrub must repair quota accounting before releasing the state lock"
        );
        assert_eq!(
            state
                .objects
                .get(&meta.object_id)
                .expect("object should remain")
                .symbols
                .len(),
            1,
            "corrupt symbol should be removed"
        );
    }

    /// Recovery may encounter a delete for a symbol already scrubbed while
    /// loading older state. `apply_delete_symbol` must converge on the requested
    /// post-condition (ESI absent), preserving recovery of WALs written before
    /// symbol transactions held the state lock throughout validation and apply.
    #[test]
    fn apply_delete_symbol_tolerates_already_scrubbed_target() {
        let meta = test_symbol_meta(13);
        let valid = test_symbol(13, 0, 9);
        let valid_size = DurableSymbolState::symbol_size(&valid);

        let mut state = DurableSymbolState::default();
        state
            .apply_put_object_meta(meta.clone())
            .expect("object meta should load");
        state
            .apply_put_symbol(PersistentStoredSymbol {
                meta: valid.meta.clone(),
                data: valid.data.to_vec(),
            })
            .expect("valid symbol should load");

        // Inject a corrupt symbol that scrub will remove on the next read.
        let corrupt_esi = 77;
        let corrupt = StoredSymbol {
            meta: SymbolMeta {
                object_id: meta.object_id,
                esi: corrupt_esi,
                zone_id: meta.zone_id.clone(),
                source_node: Some(77),
                stored_at: 77,
            },
            data: Bytes::from(vec![0xCD; usize::from(meta.oti.symbol_size) - 1]),
        };
        let corrupt_size = DurableSymbolState::symbol_size(&corrupt);
        state.used_bytes = state.used_bytes.saturating_add(corrupt_size);
        state
            .objects
            .get_mut(&meta.object_id)
            .expect("object must exist")
            .symbols
            .insert(corrupt.meta.esi, corrupt);

        // Simulate the validate→scrub→apply race: the read-locked validate
        // saw the corrupt symbol present, then a concurrent reader scrubbed
        // it, and now apply runs against the scrubbed state.
        assert!(state.scrub_object_if_present(&meta.object_id));
        assert!(
            !state
                .objects
                .get(&meta.object_id)
                .expect("object should remain")
                .symbols
                .contains_key(&corrupt_esi),
            "scrub must have removed the corrupt symbol before apply runs"
        );

        // Apply MUST succeed even though the symbol is no longer present.
        state
            .apply_loaded_mutation(SymbolWalOp::DeleteSymbol {
                object_id: meta.object_id,
                esi: corrupt_esi,
            })
            .expect("apply_delete_symbol must tolerate scrub-removed targets");

        // The valid symbol is unchanged and quota accounting is consistent.
        assert_eq!(
            state.used_bytes,
            object_metadata_size(&meta) + valid_size,
            "used_bytes must reflect only the valid symbol after the tolerated apply"
        );
        assert_eq!(
            state
                .objects
                .get(&meta.object_id)
                .expect("object should remain")
                .symbols
                .len(),
            1,
            "valid symbol must remain after the tolerated apply"
        );
    }

    #[fcp_async_core::runtime::test]
    async fn durable_symbol_metadata_quota_survives_wal_and_snapshot_recovery() {
        let directory = TempDir::new().unwrap();
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            for checkpointed in [false, true] {
                let mut config = DurableSymbolStoreConfig::new(
                    directory
                        .path()
                        .join(format!("{}-{checkpointed}", mac_key.is_some())),
                );
                let meta = high_k_symbol_meta(1);
                let other = high_k_symbol_meta(2);
                let metadata_charge = object_metadata_size(&meta);
                config.max_bytes =
                    metadata_charge + DurableSymbolState::symbol_size(&test_symbol(1, 0, 7));
                config.checkpoint_after_ops = 0;
                config.mac_key = mac_key;
                let store = DurableSymbolStore::open(config.clone()).unwrap();
                store.put_object_meta(meta.clone()).await.unwrap();
                assert_eq!(store.storage_used().await, metadata_charge);
                store.put_object_meta(meta.clone()).await.unwrap();
                assert_eq!(store.storage_used().await, metadata_charge);

                let before_rejection = stored_file_bytes(&config.root_dir);
                assert!(matches!(
                    store.put_object_meta(other.clone()).await,
                    Err(SymbolStoreError::QuotaExceeded { .. })
                ));
                assert_eq!(stored_file_bytes(&config.root_dir), before_rejection);
                assert!(store.state.lock().await.write_fence.is_none());
                store.put_symbol(test_symbol(1, 0, 7)).await.unwrap();
                assert_eq!(store.storage_used().await, config.max_bytes);
                if checkpointed {
                    store.checkpoint().await.unwrap();
                }
                drop(store);

                let before_recovery = stored_file_bytes(&config.root_dir);
                let mut insufficient = config.clone();
                insufficient.max_bytes -= 1;
                for access in [DurableAccess::ReadOnly, DurableAccess::ReadWrite] {
                    assert!(matches!(
                        DurableSymbolStore::open_with_access(insufficient.clone(), access),
                        Err(SymbolStoreError::QuotaExceeded { .. })
                    ));
                    assert_eq!(stored_file_bytes(&config.root_dir), before_recovery);
                    let recovered =
                        DurableSymbolStore::open_with_access(config.clone(), access).unwrap();
                    assert_eq!(recovered.storage_used().await, config.max_bytes);
                    assert_eq!(
                        recovered.get_object_meta(&meta.object_id).await.unwrap(),
                        meta
                    );
                    assert_eq!(
                        recovered.get_symbol(&meta.object_id, 0).await.unwrap().data,
                        test_symbol(1, 0, 7).data
                    );
                }

                let recovered = DurableSymbolStore::open(config.clone()).unwrap();
                recovered.delete_symbol(&meta.object_id, 0).await.unwrap();
                assert_eq!(recovered.storage_used().await, metadata_charge);
                recovered.delete_object(&meta.object_id).await.unwrap();
                assert_eq!(recovered.storage_used().await, 0);
                recovered.put_object_meta(other.clone()).await.unwrap();
                drop(recovered);
                let recovered = DurableSymbolStore::open(config).unwrap();
                assert_eq!(recovered.storage_used().await, object_metadata_size(&other));
                assert!(recovered.get_object_meta(&meta.object_id).await.is_err());
            }
        }
    }

    #[fcp_async_core::runtime::test]
    async fn durable_symbol_metadata_quota_rejects_before_first_wal_append() {
        let directory = TempDir::new().unwrap();
        let meta = test_symbol_meta(1);
        for max_bytes in [0, object_metadata_size(&meta) - 1] {
            let mut config =
                DurableSymbolStoreConfig::new(directory.path().join(max_bytes.to_string()));
            config.max_bytes = max_bytes;
            let store = DurableSymbolStore::open(config.clone()).unwrap();
            let before = stored_file_bytes(&config.root_dir);
            assert!(matches!(
                store.put_object_meta(meta.clone()).await,
                Err(SymbolStoreError::QuotaExceeded { .. })
            ));
            assert_eq!(store.storage_used().await, 0);
            assert!(store.list_zone(&meta.zone_id).await.is_empty());
            assert_eq!(stored_file_bytes(&config.root_dir), before);
        }
    }

    #[fcp_async_core::runtime::test]
    async fn durable_symbol_snapshot_cannot_overwrite_metadata_or_double_charge_symbols() {
        let directory = TempDir::new().unwrap();
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            let mut config =
                DurableSymbolStoreConfig::new(directory.path().join(mac_key.is_some().to_string()));
            config.mac_key = mac_key;
            fs::create_dir_all(&config.root_dir).unwrap();
            let snapshot_path = config.root_dir.join("symbols.snapshot.json");
            let meta = test_symbol_meta(1);
            let symbol = test_symbol(1, 0, 7);
            let entry = || SymbolSnapshotEntry {
                meta: meta.clone(),
                symbols: vec![PersistentStoredSymbol {
                    meta: symbol.meta.clone(),
                    data: symbol.data.to_vec(),
                }],
            };
            let duplicate_objects = SymbolSnapshot {
                objects: vec![entry(), entry()],
            };
            write_snapshot(
                &snapshot_path,
                0,
                &duplicate_objects,
                mac_key.as_ref(),
                MAX_SNAPSHOT_BYTES,
            )
            .unwrap();
            let before = stored_file_bytes(&config.root_dir);
            assert!(matches!(
                DurableSymbolStore::open_read_only(config.clone()),
                Err(SymbolStoreError::InvalidSymbol { .. })
            ));
            assert_eq!(stored_file_bytes(&config.root_dir), before);

            let mut duplicate_symbols = entry();
            duplicate_symbols.symbols.push(PersistentStoredSymbol {
                meta: symbol.meta.clone(),
                data: symbol.data.to_vec(),
            });
            write_snapshot(
                &snapshot_path,
                0,
                &SymbolSnapshot {
                    objects: vec![duplicate_symbols],
                },
                mac_key.as_ref(),
                MAX_SNAPSHOT_BYTES,
            )
            .unwrap();
            config.max_bytes =
                object_metadata_size(&meta) + DurableSymbolState::symbol_size(&symbol);
            let observed = DurableSymbolStore::open_read_only(config.clone()).unwrap();
            assert_eq!(observed.symbol_count(&meta.object_id).await, 1);
            assert_eq!(observed.storage_used().await, config.max_bytes);
            drop(observed);

            let mut conflict = entry();
            conflict.symbols.push(PersistentStoredSymbol {
                meta: symbol.meta,
                data: vec![0xFF; symbol.data.len()],
            });
            write_snapshot(
                &snapshot_path,
                0,
                &SymbolSnapshot {
                    objects: vec![conflict],
                },
                mac_key.as_ref(),
                MAX_SNAPSHOT_BYTES,
            )
            .unwrap();
            assert!(matches!(
                DurableSymbolStore::open_read_only(config),
                Err(SymbolStoreError::InvalidSymbol { .. })
            ));
        }
    }

    #[fcp_async_core::runtime::test]
    async fn durable_symbol_sparse_high_k_metadata_stays_bounded_across_recovery() {
        let temp_dir = TempDir::new().expect("temp dir");
        for (index, mac_key) in [None, Some([0xA7; 32])].into_iter().enumerate() {
            let mut config = DurableSymbolStoreConfig::new(temp_dir.path().join(index.to_string()));
            config.checkpoint_after_ops = 0;
            config.mac_key = mac_key;
            let empty = high_k_symbol_meta(1);
            let sparse = high_k_symbol_meta(2);
            let store = DurableSymbolStore::open(config.clone()).unwrap();
            for meta in [&empty, &sparse] {
                store.put_object_meta(meta.clone()).await.unwrap();
                let state = store.state.lock().await;
                let object = state.objects.get(&meta.object_id).unwrap();
                assert_eq!(object.meta, *meta);
                assert!(object.symbols.is_empty());
                assert_eq!(object.symbols.capacity(), 0);
            }
            // Repeated metadata must preserve both the bounded map and symbols.
            store.put_symbol(test_symbol(2, 0, 7)).await.unwrap();
            store.put_symbol(test_symbol(2, 56_402, 8)).await.unwrap();
            store.put_object_meta(sparse.clone()).await.unwrap();
            assert!(!store.snapshot_path.exists());
            drop(store);

            // First recover from the WAL; then recover the same sparse state
            // from a checkpoint. Exercise legacy and authenticated envelopes.
            for checkpointed in [false, true] {
                let recovered = DurableSymbolStore::open(config.clone()).unwrap();
                for (meta, count) in [(&empty, 0), (&sparse, 2)] {
                    let state = recovered.state.lock().await;
                    let object = state.objects.get(&meta.object_id).unwrap();
                    assert_eq!(object.meta, *meta);
                    assert_eq!(object.symbols.len(), count);
                    if count == 0 {
                        assert_eq!(object.symbols.capacity(), 0);
                    }
                }
                assert_eq!(
                    recovered.storage_used().await,
                    object_metadata_size(&empty) + object_metadata_size(&sparse) + 2 * (128 + 64)
                );
                assert!(!recovered.can_reconstruct(&sparse.object_id).await);
                for (esi, node) in [(0, 7), (56_402, 8)] {
                    let symbol = recovered.get_symbol(&sparse.object_id, esi).await.unwrap();
                    assert_eq!(symbol.data, test_symbol(2, esi, node).data);
                    assert_eq!(symbol.meta.source_node, Some(node));
                }
                recovered.checkpoint().await.unwrap();
            }
        }
    }

    #[fcp_async_core::runtime::test]
    async fn durable_symbol_map_grows_past_eager_bound_without_losing_symbols() {
        let temp_dir = TempDir::new().expect("temp dir");
        let mut config = DurableSymbolStoreConfig::new(temp_dir.path().join("symbols"));
        config.checkpoint_after_ops = 0;
        config.mac_key = Some([0xB8; 32]);
        let meta = high_k_symbol_meta(3);
        let store = DurableSymbolStore::open(config.clone()).unwrap();
        store.put_object_meta(meta.clone()).await.unwrap();
        let initial_capacity = store.state.lock().await.objects[&meta.object_id]
            .symbols
            .capacity();
        let count = 2_049;
        for esi in 0..count {
            store.put_symbol(test_symbol(3, esi, 7)).await.unwrap();
        }
        assert!(
            store.state.lock().await.objects[&meta.object_id]
                .symbols
                .capacity()
                > initial_capacity
        );
        assert_eq!(store.symbol_count(&meta.object_id).await, count);
        let used = object_metadata_size(&meta) + u64::from(count) * (128 + 64);
        assert_eq!(store.storage_used().await, used);

        store.put_symbol(test_symbol(3, 0, 7)).await.unwrap();
        let mut conflicting = test_symbol(3, 0, 7);
        conflicting.data = Bytes::from(vec![0xFF; 128]);
        assert!(matches!(
            store.put_symbol(conflicting).await,
            Err(SymbolStoreError::InvalidSymbol { .. })
        ));
        assert_eq!(store.storage_used().await, used);
        drop(store);

        // Growth is an allocation policy, not a symbol-count limit. Preserve
        // all accepted symbols through both recovery formats and deletions.
        for checkpointed in [false, true] {
            let recovered = DurableSymbolStore::open(config.clone()).unwrap();
            assert_eq!(recovered.symbol_count(&meta.object_id).await, count);
            assert_eq!(recovered.storage_used().await, used);
            assert_eq!(
                recovered.get_object_meta(&meta.object_id).await.unwrap(),
                meta
            );
            for esi in [0, count - 1] {
                let symbol = recovered.get_symbol(&meta.object_id, esi).await.unwrap();
                assert_eq!(symbol.data, test_symbol(3, esi, 7).data);
            }
            if checkpointed {
                recovered
                    .delete_symbol(&meta.object_id, count - 1)
                    .await
                    .unwrap();
                assert_eq!(recovered.symbol_count(&meta.object_id).await, count - 1);
                assert_eq!(recovered.storage_used().await, used - (128 + 64));
            } else {
                recovered.checkpoint().await.unwrap();
            }
        }
    }

    #[fcp_async_core::runtime::test]
    async fn durable_symbol_store_recovers_after_restart() {
        let temp_dir = TempDir::new().expect("temp dir");
        let mut config = DurableSymbolStoreConfig::new(temp_dir.path().join("symbols"));
        config.checkpoint_after_ops = 64;
        config.local_node_id = 9;

        let store = DurableSymbolStore::open(config.clone()).expect("open symbol store");
        let object_id = test_object_id(5);
        store
            .put_object_meta(test_symbol_meta(5))
            .await
            .expect("put meta");
        store
            .put_symbol(test_symbol(5, 0, 2))
            .await
            .expect("put symbol 0");
        store
            .put_symbol(test_symbol(5, 1, 3))
            .await
            .expect("put symbol 1");
        drop(store);

        let reopened = DurableSymbolStore::open(config).expect("reopen symbol store");
        let meta = reopened
            .get_object_meta(&object_id)
            .await
            .expect("get meta");
        assert_eq!(meta.source_symbols, 4);
        assert_eq!(reopened.symbol_count(&object_id).await, 2);
        let distribution = reopened
            .get_distribution(&object_id)
            .await
            .expect("distribution");
        assert_eq!(distribution.total_symbols, 2);
        assert_eq!(distribution.distinct_nodes(), 2);
    }

    #[fcp_async_core::runtime::test]
    async fn durable_symbol_store_truncates_torn_wal_tail() {
        let temp_dir = TempDir::new().expect("temp dir");
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            let mut config = DurableSymbolStoreConfig::new(
                temp_dir
                    .path()
                    .join(format!("symbols-{}", mac_key.is_some())),
            );
            config.checkpoint_after_ops = 0;
            config.mac_key = mac_key;

            let store = DurableSymbolStore::open(config.clone()).expect("open symbol store");
            store
                .put_object_meta(test_symbol_meta(8))
                .await
                .expect("put meta");
            store
                .put_symbol(test_symbol(8, 0, 4))
                .await
                .expect("put symbol");
            drop(store);

            let wal_path = config.root_dir.join("symbols.wal.jsonl");
            let committed = fs::read(&wal_path).unwrap();
            let mut wal = OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .expect("open wal");
            wal.write_all(br#"{"version":1,"seq":999"#)
                .expect("append torn tail");
            wal.sync_all().expect("sync torn tail");
            drop(wal);

            let before = fs::read(&wal_path).unwrap();
            assert!(DurableSymbolStore::open_read_only(config.clone()).is_err());
            assert_eq!(fs::read(&wal_path).unwrap(), before);

            let reopened = DurableSymbolStore::open(config.clone()).expect("reopen symbol store");
            assert_eq!(reopened.symbol_count(&test_object_id(8)).await, 1);
            assert_eq!(fs::read(&wal_path).unwrap(), committed);
            reopened.put_symbol(test_symbol(8, 1, 5)).await.unwrap();
            drop(reopened);
            let recovered = DurableSymbolStore::open(config).unwrap();
            assert_eq!(recovered.symbol_count(&test_object_id(8)).await, 2);
        }
    }

    // ─────────────────────────────────────────────────────────────────
    // dgbtx: V2 keyed-MAC envelope regression tests.
    //
    // SilverFox's gamma audit observed that the pre-dgbtx WAL/snapshot
    // checksums were unkeyed BLAKE3, so a tamperer with file-system
    // access could:
    //   - forge `Delete` / `SetRetention` / `DeleteSymbol` records by
    //     recomputing the unkeyed checksum,
    //   - rewrite a snapshot to omit objects (advancing `last_seq` past
    //     them) and then reattach a forged WAL prefix,
    //   - replay an old keyed record at a lower seq.
    // The V2 envelope authenticates `(version, seq, op)` with a per-
    // store secret key; these tests pin the verifier behaviour.
    // ─────────────────────────────────────────────────────────────────

    const TEST_MAC_KEY: [u8; 32] = [0xA5; 32];
    const OTHER_MAC_KEY: [u8; 32] = [0x5A; 32];

    fn dgbtx_object_config(
        path: &Path,
        mac_key: Option<[u8; 32]>,
        allow_legacy_unauth: bool,
    ) -> DurableObjectStoreConfig {
        let mut config = DurableObjectStoreConfig::new(path);
        config.checkpoint_after_ops = 0;
        config.mac_key = mac_key;
        config.allow_legacy_unauth = allow_legacy_unauth;
        config
    }

    fn dgbtx_symbol_config(
        path: &Path,
        mac_key: Option<[u8; 32]>,
        allow_legacy_unauth: bool,
    ) -> DurableSymbolStoreConfig {
        let mut config = DurableSymbolStoreConfig::new(path);
        config.checkpoint_after_ops = 0;
        config.mac_key = mac_key;
        config.allow_legacy_unauth = allow_legacy_unauth;
        config
    }

    #[derive(Clone, Copy, Debug)]
    enum CompleteWalCorruption {
        MalformedJson,
        MissingOperation,
        ChecksumMismatch,
        UnknownVersion,
        SequenceRegression,
    }

    impl CompleteWalCorruption {
        const ALL: [Self; 5] = [
            Self::MalformedJson,
            Self::MissingOperation,
            Self::ChecksumMismatch,
            Self::UnknownVersion,
            Self::SequenceRegression,
        ];

        const fn reason_fragment(self) -> &'static str {
            match self {
                Self::MalformedJson | Self::MissingOperation => "malformed",
                Self::ChecksumMismatch => "mismatch",
                Self::UnknownVersion => "unknown envelope version",
                Self::SequenceRegression => "seq regression",
            }
        }
    }

    fn corrupt_complete_wal_record<T: Serialize + DeserializeOwned>(
        original: &[u8],
        record_index: usize,
        corruption: CompleteWalCorruption,
        mac_key: Option<&[u8; 32]>,
    ) -> Vec<u8> {
        let mut records: Vec<_> = original
            .split_inclusive(|byte| *byte == b'\n')
            .map(<[u8]>::to_vec)
            .collect();
        match corruption {
            CompleteWalCorruption::MalformedJson => records[record_index][0] = b'!',
            CompleteWalCorruption::MissingOperation => {
                // A complete invalid envelope must remain on disk even if it
                // cannot be deserialized far enough to check its checksum.
                let mut envelope: serde_json::Value =
                    serde_json::from_slice(&records[record_index]).unwrap();
                envelope.as_object_mut().unwrap().remove("op");
                records[record_index] = serde_json::to_vec(&envelope).unwrap();
                records[record_index].push(b'\n');
            }
            CompleteWalCorruption::ChecksumMismatch
            | CompleteWalCorruption::UnknownVersion
            | CompleteWalCorruption::SequenceRegression => {
                let mut envelope: WalEnvelope<T> =
                    serde_json::from_slice(&records[record_index]).unwrap();
                match corruption {
                    CompleteWalCorruption::ChecksumMismatch => envelope.checksum[0] ^= 1,
                    CompleteWalCorruption::UnknownVersion => envelope.version = 99,
                    CompleteWalCorruption::SequenceRegression => {
                        envelope.seq -= 1;
                        // Authenticate the changed sequence so this case must
                        // reach the ordering check, not fail the checksum first.
                        envelope.checksum = hash_json_bounded(
                            mac_key,
                            &(envelope.version, envelope.seq, &envelope.op),
                            u64::MAX,
                        )
                        .unwrap();
                    }
                    _ => unreachable!("JSON corruption cases were handled separately"),
                }
                records[record_index] = serde_json::to_vec(&envelope).unwrap();
                records[record_index].push(b'\n');
            }
        }
        records.concat()
    }

    #[tokio::test]
    async fn object_wal_rejects_corrupt_complete_records_without_truncation() {
        let temp_dir = TempDir::new().unwrap();
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            let root = temp_dir
                .path()
                .join(format!("objects-{}", mac_key.is_some()));
            let config = dgbtx_object_config(&root, mac_key, false);
            let store = DurableObjectStore::open(config.clone()).unwrap();
            for seed in 1..=3 {
                store.put(test_object(seed)).await.unwrap();
            }
            let wal_path = store.wal_path.clone();
            drop(store);
            let original = fs::read(&wal_path).unwrap();

            // Damage both interior records and the final complete record.
            // Neither one is evidence of an interrupted append.
            for record_index in 0..3 {
                for corruption in CompleteWalCorruption::ALL {
                    let corrupt = corrupt_complete_wal_record::<ObjectWalOp>(
                        &original,
                        record_index,
                        corruption,
                        mac_key.as_ref(),
                    );
                    fs::write(&wal_path, &corrupt).unwrap();
                    let before = stored_file_bytes(&config.root_dir);
                    for allow_legacy_unauth in [false, true] {
                        let mut recovery_config = config.clone();
                        recovery_config.allow_legacy_unauth = allow_legacy_unauth;
                        for access in [DurableAccess::ReadOnly, DurableAccess::ReadWrite] {
                            let result = if access == DurableAccess::ReadOnly {
                                DurableObjectStore::open_read_only(recovery_config.clone())
                            } else {
                                DurableObjectStore::open(recovery_config.clone())
                            };
                            let error = result.err().expect("complete corruption must fail closed");
                            match error {
                                ObjectStoreError::TamperedAuditEnvelope { reason, .. }
                                    if mac_key.is_some() =>
                                {
                                    assert!(reason.contains(corruption.reason_fragment()));
                                }
                                ObjectStoreError::Io(reason) if mac_key.is_none() => {
                                    assert!(reason.contains(corruption.reason_fragment()));
                                }
                                other => panic!("unexpected {corruption:?} error: {other}"),
                            }
                            assert_eq!(stored_file_bytes(&config.root_dir), before);
                        }
                    }
                }
            }

            // Restoring the damaged fixture recovers every acknowledged
            // operation, including records after the corruption.
            fs::write(&wal_path, &original).unwrap();
            let recovered = DurableObjectStore::open(config).unwrap();
            for seed in 1..=3 {
                assert_eq!(
                    recovered.get(&test_object_id(seed)).await.unwrap().body,
                    test_object(seed).body
                );
            }
            assert_eq!(fs::read(&wal_path).unwrap(), original);
        }
    }

    #[tokio::test]
    async fn symbol_wal_rejects_corrupt_complete_records_without_truncation() {
        let temp_dir = TempDir::new().unwrap();
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            let root = temp_dir
                .path()
                .join(format!("symbols-{}", mac_key.is_some()));
            let config = dgbtx_symbol_config(&root, mac_key, false);
            let store = DurableSymbolStore::open(config.clone()).unwrap();
            store.put_object_meta(test_symbol_meta(1)).await.unwrap();
            store.put_symbol(test_symbol(1, 0, 7)).await.unwrap();
            store.put_symbol(test_symbol(1, 1, 8)).await.unwrap();
            let wal_path = store.wal_path.clone();
            drop(store);
            let original = fs::read(&wal_path).unwrap();

            for record_index in 0..3 {
                for corruption in CompleteWalCorruption::ALL {
                    let corrupt = corrupt_complete_wal_record::<SymbolWalOp>(
                        &original,
                        record_index,
                        corruption,
                        mac_key.as_ref(),
                    );
                    fs::write(&wal_path, &corrupt).unwrap();
                    let before = stored_file_bytes(&config.root_dir);
                    for allow_legacy_unauth in [false, true] {
                        let mut recovery_config = config.clone();
                        recovery_config.allow_legacy_unauth = allow_legacy_unauth;
                        for access in [DurableAccess::ReadOnly, DurableAccess::ReadWrite] {
                            let result = if access == DurableAccess::ReadOnly {
                                DurableSymbolStore::open_read_only(recovery_config.clone())
                            } else {
                                DurableSymbolStore::open(recovery_config.clone())
                            };
                            let error = result.err().expect("complete corruption must fail closed");
                            match error {
                                SymbolStoreError::TamperedAuditEnvelope { reason, .. }
                                    if mac_key.is_some() =>
                                {
                                    assert!(reason.contains(corruption.reason_fragment()));
                                }
                                SymbolStoreError::Io(reason) if mac_key.is_none() => {
                                    assert!(reason.contains(corruption.reason_fragment()));
                                }
                                other => panic!("unexpected {corruption:?} error: {other}"),
                            }
                            assert_eq!(stored_file_bytes(&config.root_dir), before);
                        }
                    }
                }
            }

            fs::write(&wal_path, &original).unwrap();
            let recovered = DurableSymbolStore::open(config).unwrap();
            assert_eq!(recovered.symbol_count(&test_object_id(1)).await, 2);
            for (esi, source_node) in [(0, 7), (1, 8)] {
                assert_eq!(
                    recovered
                        .get_symbol(&test_object_id(1), esi)
                        .await
                        .unwrap()
                        .data,
                    test_symbol(1, esi, source_node).data
                );
            }
            assert_eq!(fs::read(&wal_path).unwrap(), original);
        }
    }

    #[test]
    fn wal_rejects_oversized_records_without_truncation() {
        let temp_dir = TempDir::new().unwrap();
        for mac_key in [None, Some(TEST_MAC_KEY)] {
            for access in [DurableAccess::ReadOnly, DurableAccess::ReadWrite] {
                let wal_path = temp_dir.path().join(format!(
                    "{}-{}.wal.jsonl",
                    mac_key.is_some(),
                    access == DurableAccess::ReadOnly
                ));
                append_wal_record(
                    &wal_path,
                    1,
                    &ObjectWalOp::Delete {
                        object_id: test_object_id(1),
                    },
                    mac_key.as_ref(),
                    MAX_WAL_RECORD_BYTES,
                )
                .unwrap();
                let original = fs::read(&wal_path).unwrap();
                let cap = original.len() + 1;
                let mut oversized = original.clone();
                oversized.extend(std::iter::repeat_n(b'x', cap + 1));
                oversized.push(b'\n');
                fs::write(&wal_path, &oversized).unwrap();

                let mut replayed = 0;
                let result = replay_wal_records::<ObjectWalOp, DurableIoError>(
                    WalView::capture(&wal_path).unwrap(),
                    0,
                    mac_key.as_ref(),
                    false,
                    access,
                    cap,
                    &mut None,
                    |_| {
                        replayed += 1;
                        Ok(())
                    },
                )
                .map_err(|error| error.into_store_error(std::convert::identity));
                if mac_key.is_some() {
                    assert!(matches!(
                        result,
                        Err(DurableIoError::Tampered { reason, .. })
                            if reason.contains("exceeds")
                    ));
                } else {
                    assert!(matches!(
                        result,
                        Err(DurableIoError::Other(reason)) if reason.contains("exceeds")
                    ));
                }
                assert_eq!(replayed, 1);
                assert_eq!(fs::read(&wal_path).unwrap(), oversized);
            }
        }
    }

    /// Forge a Delete record with a recomputed unkeyed checksum. Without
    /// dgbtx, the V1 checksum collapses to `BLAKE3(serde_json(op))` and
    /// the attacker only needs the on-disk seq position. With dgbtx, the
    /// MAC key is required and the forgery fails.
    #[fcp_async_core::runtime::test]
    async fn dgbtx_forged_delete_record_with_recomputed_checksum_rejected_under_v2() {
        let temp_dir = TempDir::new().expect("temp dir");
        // Open with V2 enabled (mac_key set).
        let config =
            dgbtx_object_config(&temp_dir.path().join("objects"), Some(TEST_MAC_KEY), false);
        let store = DurableObjectStore::open(config.clone()).expect("open V2 store");
        store.put(test_object(1)).await.expect("put legit");
        // Force a checkpoint so the WAL is empty and the legit record is
        // inside the snapshot. The forged WAL append below thus targets
        // seq=2 cleanly.
        store.checkpoint().await.expect("checkpoint");
        drop(store);

        // Attacker recomputes a V1 unkeyed checksum and appends a Delete.
        let wal_path = config.root_dir.join("objects.wal.jsonl");
        let op = ObjectWalOp::Delete {
            object_id: test_object_id(1),
        };
        let checksum = checksum_json(&(WAL_VERSION_V1, 2u64, &op)).expect("compute checksum");
        let envelope = WalEnvelope {
            version: WAL_VERSION_V1,
            seq: 2u64,
            checksum,
            op: &op,
        };
        let mut bytes = serde_json::to_vec(&envelope).expect("serialize");
        bytes.push(b'\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&wal_path)
            .expect("open wal");
        file.write_all(&bytes).expect("append forged");
        drop(file);

        // Reopen MUST refuse the V1 envelope when V2 is configured and
        // legacy is disallowed.
        match DurableObjectStore::open(config) {
            Err(ObjectStoreError::TamperedAuditEnvelope { reason, .. }) => {
                assert!(
                    reason.contains("V1 unkeyed envelope"),
                    "expected V1-rejection reason, got: {reason}"
                );
            }
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("forged V1 Delete must not be accepted under V2 mode"),
        }
    }

    /// A V2 envelope written under one MAC key MUST be rejected when
    /// a different (or no) MAC key is presented at read time.
    #[fcp_async_core::runtime::test]
    async fn dgbtx_v2_envelope_with_wrong_mac_key_rejected() {
        let temp_dir = TempDir::new().expect("temp dir");
        let write_config =
            dgbtx_object_config(&temp_dir.path().join("objects"), Some(TEST_MAC_KEY), false);
        let store = DurableObjectStore::open(write_config.clone()).expect("open store");
        store.put(test_object(2)).await.expect("put legit");
        drop(store);

        // Same root dir, different mac_key: the V2 MAC will not verify.
        let read_config = dgbtx_object_config(&write_config.root_dir, Some(OTHER_MAC_KEY), false);
        match DurableObjectStore::open(read_config) {
            Err(ObjectStoreError::TamperedAuditEnvelope { reason, .. }) => {
                assert!(
                    reason.contains("V2 keyed MAC mismatch"),
                    "expected V2 MAC mismatch, got: {reason}"
                );
            }
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("wrong mac_key MUST NOT decrypt a V2 envelope"),
        }
    }

    /// Tampering the `op` field of a V2 WAL envelope (without
    /// recomputing the MAC, which the attacker can't do) MUST be
    /// rejected as a tampered envelope.
    #[fcp_async_core::runtime::test]
    async fn dgbtx_v2_wal_byte_flip_in_op_rejected() {
        let temp_dir = TempDir::new().expect("temp dir");
        let config =
            dgbtx_object_config(&temp_dir.path().join("objects"), Some(TEST_MAC_KEY), false);
        let store = DurableObjectStore::open(config.clone()).expect("open store");
        store.put(test_object(3)).await.expect("put legit");
        drop(store);

        // Read the WAL, flip a byte in the body of the op, write back.
        let wal_path = config.root_dir.join("objects.wal.jsonl");
        let mut bytes = fs::read(&wal_path).expect("read wal");
        // Find a likely body byte (the seed byte 3 repeats 96 times in
        // the body; the JSON body field is `[3,3,3,...]`).
        let needle: &[u8] = b"\"body\":[";
        let pos = bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("body field present");
        // Flip the first body integer's high bit by appending a digit.
        // Specifically replace the leading "3" with "4" to corrupt the
        // first body byte's value without changing structure.
        bytes[pos + needle.len()] = b'4';
        fs::write(&wal_path, &bytes).expect("write tampered wal");

        match DurableObjectStore::open(config) {
            Err(ObjectStoreError::TamperedAuditEnvelope { reason, .. }) => {
                assert!(
                    reason.contains("V2 keyed MAC mismatch"),
                    "expected MAC mismatch on body tampering, got: {reason}"
                );
            }
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("byte-flipped V2 WAL envelope MUST NOT be accepted"),
        }
    }

    /// Tampering the snapshot `payload` field of a V2 envelope (e.g.
    /// omitting an object to silently drop it) MUST be rejected.
    #[fcp_async_core::runtime::test]
    async fn dgbtx_v2_snapshot_byte_flip_in_payload_rejected() {
        let temp_dir = TempDir::new().expect("temp dir");
        let config =
            dgbtx_object_config(&temp_dir.path().join("objects"), Some(TEST_MAC_KEY), false);
        let store = DurableObjectStore::open(config.clone()).expect("open store");
        store.put(test_object(4)).await.expect("put legit");
        store.checkpoint().await.expect("checkpoint");
        drop(store);

        let snapshot_path = config.root_dir.join("objects.snapshot.json");
        let mut bytes = fs::read(&snapshot_path).expect("read snapshot");
        // Flip a byte inside the payload. Find the body array marker.
        // test_object(4) has body = vec![4; 96] → JSON `[4,4,...]`. Replace
        // the first body byte's digit with `9` so the post-deserialize
        // payload differs from the MAC-covered original.
        let needle: &[u8] = b"\"body\":[";
        let pos = bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("body present");
        bytes[pos + needle.len()] = b'9';
        fs::write(&snapshot_path, &bytes).expect("write tampered snapshot");

        match DurableObjectStore::open(config) {
            Err(ObjectStoreError::TamperedAuditEnvelope { reason, .. }) => {
                assert!(
                    reason.contains("V2 keyed MAC mismatch"),
                    "expected snapshot MAC mismatch, got: {reason}"
                );
            }
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("tampered V2 snapshot MUST NOT be accepted"),
        }
    }

    /// `allow_legacy_unauth = true` is the migration knob — V1
    /// envelopes load successfully when set, so a node can ingest
    /// pre-dgbtx data and rewrite it as V2 on the next checkpoint.
    #[fcp_async_core::runtime::test]
    async fn dgbtx_v1_envelope_loads_under_legacy_flag() {
        let temp_dir = TempDir::new().expect("temp dir");
        // First, write data with no mac_key (V1 envelopes on disk).
        let v1_config = dgbtx_object_config(&temp_dir.path().join("objects"), None, false);
        let store = DurableObjectStore::open(v1_config.clone()).expect("open V1 store");
        store.put(test_object(5)).await.expect("put");
        drop(store);

        // Reopen with V2 mac_key set + allow_legacy_unauth=true. The V1
        // tail must load.
        let migration_config = dgbtx_object_config(&v1_config.root_dir, Some(TEST_MAC_KEY), true);
        let migrated =
            DurableObjectStore::open(migration_config.clone()).expect("migration must load V1");
        assert!(migrated.exists(&test_object_id(5)).await);

        // After a checkpoint, the snapshot is written as V2 — reopening
        // without the legacy flag now succeeds (V1 WAL was cleared by
        // checkpoint, V2 snapshot verifies under mac_key).
        migrated.checkpoint().await.expect("checkpoint to V2");
        drop(migrated);

        let strict_config = dgbtx_object_config(&v1_config.root_dir, Some(TEST_MAC_KEY), false);
        let strict = DurableObjectStore::open(strict_config).expect("V2 reopen after checkpoint");
        assert!(strict.exists(&test_object_id(5)).await);
    }

    /// Snapshot-omission attack: rewrite the snapshot to drop an object
    /// (advancing `last_seq` so WAL replay starts after the dropped
    /// record). Under V1 unkeyed mode, an attacker who recomputes the
    /// checksum can do this; under V2 the MAC is unforgeable.
    #[fcp_async_core::runtime::test]
    async fn dgbtx_v2_snapshot_omission_rejected() {
        let temp_dir = TempDir::new().expect("temp dir");
        let config =
            dgbtx_object_config(&temp_dir.path().join("objects"), Some(TEST_MAC_KEY), false);
        let store = DurableObjectStore::open(config.clone()).expect("open store");
        store.put(test_object(6)).await.expect("put 6");
        store.put(test_object(7)).await.expect("put 7");
        store.checkpoint().await.expect("checkpoint");
        drop(store);

        // Read the V2 snapshot, drop one of the objects from the
        // payload, and write back. The MAC over the original payload
        // is left untouched — but it no longer matches the modified
        // payload so verification fails.
        let snapshot_path = config.root_dir.join("objects.snapshot.json");
        let mut bytes = fs::read(&snapshot_path).expect("read snapshot");
        // Locate the second object's body (a run of 7s) and overwrite
        // a digit. (Easier than parsing JSON to delete the object.)
        let needle: &[u8] = b"7,7,7,7,7,7,7,7,7,7";
        let pos = bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("seed-7 body present");
        bytes[pos] = b'9';
        fs::write(&snapshot_path, &bytes).expect("write tampered snapshot");

        match DurableObjectStore::open(config) {
            Err(ObjectStoreError::TamperedAuditEnvelope { reason, .. }) => {
                assert!(
                    reason.contains("V2 keyed MAC mismatch"),
                    "expected MAC mismatch on snapshot omission, got: {reason}"
                );
            }
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("snapshot omission MUST NOT survive V2 verification"),
        }
    }

    /// Symbol-store equivalent: forged `DeleteSymbol` with recomputed
    /// V1 checksum is rejected under V2.
    #[fcp_async_core::runtime::test]
    async fn dgbtx_symbol_forged_delete_with_recomputed_checksum_rejected_under_v2() {
        let temp_dir = TempDir::new().expect("temp dir");
        let config =
            dgbtx_symbol_config(&temp_dir.path().join("symbols"), Some(TEST_MAC_KEY), false);
        let store = DurableSymbolStore::open(config.clone()).expect("open V2 symbol store");
        store
            .put_object_meta(test_symbol_meta(8))
            .await
            .expect("put meta");
        store
            .put_symbol(test_symbol(8, 0, 1))
            .await
            .expect("put sym");
        store.checkpoint().await.expect("checkpoint");
        drop(store);

        let wal_path = config.root_dir.join("symbols.wal.jsonl");
        let op = SymbolWalOp::DeleteSymbol {
            object_id: test_object_id(8),
            esi: 0,
        };
        let checksum = checksum_json(&(WAL_VERSION_V1, 3u64, &op)).expect("compute checksum");
        let envelope = WalEnvelope {
            version: WAL_VERSION_V1,
            seq: 3u64,
            checksum,
            op: &op,
        };
        let mut bytes = serde_json::to_vec(&envelope).expect("serialize");
        bytes.push(b'\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&wal_path)
            .expect("open wal");
        file.write_all(&bytes).expect("append forged");
        drop(file);

        match DurableSymbolStore::open(config) {
            Err(SymbolStoreError::TamperedAuditEnvelope { reason, .. }) => {
                assert!(
                    reason.contains("V1 unkeyed envelope"),
                    "expected V1-rejection reason, got: {reason}"
                );
            }
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("forged V1 DeleteSymbol must not be accepted under V2 mode"),
        }
    }

    /// Replay attack: take a legitimate V2 record from the WAL and
    /// re-append it at the same seq (or lower). The seq-regression check
    /// fires before MAC verification can be tricked.
    #[fcp_async_core::runtime::test]
    async fn dgbtx_v2_seq_regression_rejected() {
        let temp_dir = TempDir::new().expect("temp dir");
        let config =
            dgbtx_object_config(&temp_dir.path().join("objects"), Some(TEST_MAC_KEY), false);
        let store = DurableObjectStore::open(config.clone()).expect("open store");
        store.put(test_object(9)).await.expect("put 9");
        store.put(test_object(10)).await.expect("put 10");
        drop(store);

        // Read the WAL — duplicate the first record (seq=1) by appending
        // it after the seq=2 record. Both lines carry valid V2 MACs but
        // the seq sequence regresses (3 -> 1 if we replay).
        let wal_path = config.root_dir.join("objects.wal.jsonl");
        let original = fs::read(&wal_path).expect("read wal");
        // The WAL is two newline-terminated lines. Find the first.
        let first_newline = original
            .iter()
            .position(|&b| b == b'\n')
            .expect("first newline");
        let first_line = &original[..=first_newline];
        let mut tampered = original.clone();
        tampered.extend_from_slice(first_line);
        fs::write(&wal_path, &tampered).expect("write replay tail");

        match DurableObjectStore::open(config) {
            Err(ObjectStoreError::TamperedAuditEnvelope { reason, .. }) => {
                assert!(
                    reason.contains("seq regression"),
                    "expected seq regression diagnosis, got: {reason}"
                );
            }
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("seq replay MUST be rejected under V2"),
        }
    }

    /// Snapshot written under V2 cannot be downgraded to a forged V1
    /// snapshot — a tamperer who replaces the snapshot envelope's
    /// `version` field (and recomputes the V1 checksum) is rejected
    /// when V2 is configured and legacy is disallowed.
    #[fcp_async_core::runtime::test]
    async fn dgbtx_v2_snapshot_downgrade_to_v1_rejected() {
        let temp_dir = TempDir::new().expect("temp dir");
        let config =
            dgbtx_object_config(&temp_dir.path().join("objects"), Some(TEST_MAC_KEY), false);
        let store = DurableObjectStore::open(config.clone()).expect("open store");
        store.put(test_object(11)).await.expect("put 11");
        store.checkpoint().await.expect("checkpoint");
        drop(store);

        // Build a forged V1 snapshot with an unkeyed checksum that
        // covers a different payload (omitting object 11).
        let snapshot_path = config.root_dir.join("objects.snapshot.json");
        let empty_snapshot = ObjectSnapshot { objects: vec![] };
        write_snapshot(&snapshot_path, 1, &empty_snapshot, None, MAX_SNAPSHOT_BYTES)
            .expect("write forged V1 snapshot");

        match DurableObjectStore::open(config) {
            Err(ObjectStoreError::TamperedAuditEnvelope { reason, .. }) => {
                assert!(
                    reason.contains("V1 unkeyed envelope"),
                    "expected V1-downgrade rejection, got: {reason}"
                );
            }
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("V2-to-V1 snapshot downgrade MUST be rejected"),
        }
    }

    /// Sanity check: V2 round-trip works end-to-end. Write V2, reopen
    /// with the same key, verify state survives.
    #[fcp_async_core::runtime::test]
    async fn dgbtx_v2_round_trip_preserves_state() {
        let temp_dir = TempDir::new().expect("temp dir");
        let config =
            dgbtx_object_config(&temp_dir.path().join("objects"), Some(TEST_MAC_KEY), false);
        let store = DurableObjectStore::open(config.clone()).expect("open V2 store");
        store.put(test_object(12)).await.expect("put 12");
        store
            .set_retention(
                &test_object_id(12),
                RetentionClass::Lease { expires_at: 99 },
            )
            .await
            .expect("set retention");
        store.put(test_object(13)).await.expect("put 13");
        store.checkpoint().await.expect("checkpoint");
        store.put(test_object(14)).await.expect("put 14");
        drop(store);

        let reopened = DurableObjectStore::open(config).expect("reopen V2");
        assert!(reopened.exists(&test_object_id(12)).await);
        assert!(reopened.exists(&test_object_id(13)).await);
        assert!(reopened.exists(&test_object_id(14)).await);
        let recovered = reopened.get(&test_object_id(12)).await.expect("get 12");
        assert!(matches!(
            recovered.storage.retention,
            RetentionClass::Lease { expires_at: 99 }
        ));
    }

    /// Symbol-store V2 round-trip sanity check.
    #[fcp_async_core::runtime::test]
    async fn dgbtx_symbol_v2_round_trip_preserves_state() {
        let temp_dir = TempDir::new().expect("temp dir");
        let config =
            dgbtx_symbol_config(&temp_dir.path().join("symbols"), Some(TEST_MAC_KEY), false);
        let store = DurableSymbolStore::open(config.clone()).expect("open V2 symbol store");
        store
            .put_object_meta(test_symbol_meta(15))
            .await
            .expect("put meta");
        store
            .put_symbol(test_symbol(15, 0, 1))
            .await
            .expect("put sym 0");
        store.checkpoint().await.expect("checkpoint");
        store
            .put_symbol(test_symbol(15, 1, 2))
            .await
            .expect("put sym 1");
        drop(store);

        let reopened = DurableSymbolStore::open(config).expect("reopen V2 symbol store");
        assert_eq!(reopened.symbol_count(&test_object_id(15)).await, 2);
    }
}
