//! Shared, fail-fast resource admission for connector-state transfers.
//!
//! The service owns this state; there is no process-global registry or waiter
//! queue. Reservations cover declared canonical bytes, wire bytes and object
//! counts, not allocator overhead. They end when the service future ends;
//! already-admitted durable store work retains its own cancellation semantics.
//!
//! Validated immutable export snapshots have a separate bounded memory cache.
//! Cache membership is not authorization. The service rechecks grants and peer
//! continuity on every use. Snapshots expire by monotonic age, without extending
//! their age on access, and are reclaimed lazily on cache activity or service drop.

#![allow(clippy::missing_errors_doc)]

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use fcp_async_core::channel::oneshot;

use super::{ConnectorStateExportRequest, ConnectorStateTransferLimits, validate_metadata};
use crate::{HostError, HostResult};

const MAX_CACHE_ENTRIES: usize = 16;
const MAX_CACHE_BYTES: usize = 16 * 1024 * 1024;
const CACHE_MAX_AGE: Duration = Duration::from_secs(60);
const MAX_ACTIVE: usize = 8;
const MAX_PER_PEER: usize = 2;
const MAX_CANONICAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_WIRE_BYTES: usize = 16 * 1024 * 1024;
const MAX_OBJECTS: usize = 8192;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Usage {
    active: usize,
    canonical_bytes: usize,
    wire_bytes: usize,
    objects: usize,
}

impl Usage {
    fn reserve(self, limits: ConnectorStateTransferLimits) -> HostResult<Self> {
        Ok(Self {
            active: bounded_add(self.active, 1, MAX_ACTIVE)?,
            canonical_bytes: bounded_add(
                self.canonical_bytes,
                limits.max_canonical_bytes,
                MAX_CANONICAL_BYTES,
            )?,
            wire_bytes: bounded_add(self.wire_bytes, limits.max_wire_bytes, MAX_WIRE_BYTES)?,
            objects: bounded_add(self.objects, limits.max_objects, MAX_OBJECTS)?,
        })
    }

    fn release(self, limits: ConnectorStateTransferLimits) -> Option<Self> {
        Some(Self {
            active: self.active.checked_sub(1)?,
            canonical_bytes: self
                .canonical_bytes
                .checked_sub(limits.max_canonical_bytes)?,
            wire_bytes: self.wire_bytes.checked_sub(limits.max_wire_bytes)?,
            objects: self.objects.checked_sub(limits.max_objects)?,
        })
    }
}

fn exhausted() -> HostError {
    HostError::Unavailable("connector-state transfer capacity exhausted".to_owned())
}

fn unavailable() -> HostError {
    HostError::Unavailable("connector-state transfer admission is unavailable".to_owned())
}

fn bounded_add(current: usize, requested: usize, maximum: usize) -> HostResult<usize> {
    current
        .checked_add(requested)
        .filter(|next| *next <= maximum)
        .ok_or_else(exhausted)
}

#[derive(Default)]
struct State {
    usage: Usage,
    peers: HashMap<String, usize>,
    failed: bool,
}

#[derive(Default)]
pub struct TransferRuntime {
    state: Mutex<State>,
    cache: Mutex<ExportCache>,
    source_readers: Arc<AtomicUsize>,
}

pub(super) struct SourceReaderPermit {
    readers: Arc<AtomicUsize>,
}

impl Drop for SourceReaderPermit {
    fn drop(&mut self) {
        self.readers.fetch_sub(1, Ordering::AcqRel);
    }
}

impl TransferRuntime {
    /// Reopen a fixed read-only source without blocking the async executor.
    /// The two reader slots are independent of HTTP cancellation: a worker
    /// owns its slot until it exits, then the export owns it until its captured
    /// source view is released. There is no waiter queue or background retry.
    pub(super) async fn refresh_source<T: Send + 'static>(
        &self,
        read: impl FnOnce() -> HostResult<T> + Send + 'static,
    ) -> HostResult<(T, SourceReaderPermit)> {
        self.source_readers
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                active.checked_add(1).filter(|next| *next <= 2)
            })
            .map_err(|_| {
                HostError::Unavailable("state-transfer source reader capacity exhausted".to_owned())
            })?;
        let permit = SourceReaderPermit {
            readers: Arc::clone(&self.source_readers),
        };
        let (sender, receiver) = oneshot::channel();
        std::thread::Builder::new()
            .name("fcp-state-source-reader".to_owned())
            .spawn(move || {
                let result = read();
                let _ = sender.send(result.map(|value| (value, permit)));
            })
            .map_err(|_| {
                HostError::Unavailable("state-transfer source reader could not start".to_owned())
            })?;
        receiver.await.map_err(|_| {
            HostError::Unavailable(
                "state-transfer source reader stopped before completion".to_owned(),
            )
        })?
    }


    fn lock(&self) -> HostResult<MutexGuard<'_, State>> {
        let state = self.state.lock().map_err(|_| unavailable())?;
        if state.failed {
            return Err(unavailable());
        }
        Ok(state)
    }

    /// Called after grant and transport authorization, before constructing
    /// source work, starting a paged fetch, or decoding an export response.
    pub fn admit(
        &self,
        peer: &str,
        limits: ConnectorStateTransferLimits,
    ) -> HostResult<TransferPermit<'_>> {
        validate_metadata(peer)?;
        limits.validate()?;
        let mut state = self.lock()?;
        let peer_active = state.peers.get(peer).copied().unwrap_or(0);
        let next_peer = bounded_add(peer_active, 1, MAX_PER_PEER)?;
        let next_usage = state.usage.reserve(limits)?;
        // Commit every dimension together. A rejected request cannot leave a
        // partial reservation or grow the active-peer map.
        state.peers.insert(peer.to_owned(), next_peer);
        state.usage = next_usage;
        Ok(TransferPermit {
            runtime: self,
            peer: peer.to_owned(),
            limits,
        })
    }

    #[cfg(test)]
    pub fn active(&self) -> usize {
        self.state
            .lock()
            .expect("test admission state")
            .usage
            .active
    }
}

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct ExportKey {
    peer: String,
    // This is the complete bounded, typed request, not a peer-controlled cache
    // ID. It binds the grant, connector, zone, instance, root and every limit.
    request_json: String,
}

pub struct ExportSnapshot {
    wire: String,
    digest: String,
    created_at: Instant,
}

impl ExportSnapshot {
    #[must_use]
    pub fn wire(&self) -> &str {
        &self.wire
    }
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

#[derive(Default)]
struct ExportCache {
    ready: HashMap<ExportKey, Arc<ExportSnapshot>>,
    building: HashSet<ExportKey>,
    bytes: usize,
    #[cfg(test)]
    builds_started: u64,
}

impl ExportCache {
    fn expire(&mut self, now: Instant) {
        let mut bytes = 0;
        self.ready.retain(|_, snapshot| {
            // A caller may have sampled now just before another builder
            // published under the cache lock. That is age zero, not expiry.
            let fresh = now
                .checked_duration_since(snapshot.created_at)
                .is_none_or(|age| age < CACHE_MAX_AGE);
            if fresh {
                bytes += snapshot.wire.len();
            }
            fresh
        });
        self.bytes = bytes;
    }

    fn insert(&mut self, key: ExportKey, snapshot: Arc<ExportSnapshot>) {
        self.expire(snapshot.created_at);
        // A builder is unique for its exact key. Eviction does not invalidate
        // an in-flight Arc: its live transfer still reserves the same wire
        // budget until page encoding ends. Cache and active-wire bounds add.
        while self.ready.len() >= MAX_CACHE_ENTRIES
            || self.bytes + snapshot.wire.len() > MAX_CACHE_BYTES
        {
            let oldest = self
                .ready
                .iter()
                .min_by_key(|(key, value)| (value.created_at, *key))
                .map(|(key, _)| key.clone());
            let Some(oldest) = oldest else {
                break;
            };
            if let Some(removed) = self.ready.remove(&oldest) {
                self.bytes -= removed.wire.len();
            }
        }
        self.bytes += snapshot.wire.len();
        self.ready.insert(key, snapshot);
    }
}

pub enum ExportLookup<'a> {
    Ready(Arc<ExportSnapshot>),
    Build(ExportBuild<'a>),
}

/// A cancelled or failed builder releases its key without publishing bytes.
///
/// Duplicate builders fail immediately: they never queue or repeat ancestry
/// verification while the same export is already being constructed.
pub struct ExportBuild<'a> {
    runtime: &'a TransferRuntime,
    key: ExportKey,
    max_wire_bytes: usize,
}

impl TransferRuntime {
    pub fn begin_export<'a>(
        &'a self,
        permit: &'a TransferPermit<'_>,
        request: &ConnectorStateExportRequest,
    ) -> HostResult<ExportLookup<'a>> {
        self.begin_export_at(permit, request, Instant::now())
    }

    fn begin_export_at<'a>(
        &'a self,
        permit: &'a TransferPermit<'_>,
        request: &ConnectorStateExportRequest,
        now: Instant,
    ) -> HostResult<ExportLookup<'a>> {
        permit.check(self, &permit.peer, request.limits)?;
        let key = ExportKey {
            peer: permit.peer.clone(),
            request_json: request.to_json()?,
        };
        let mut cache = self.cache.lock().map_err(|_| unavailable())?;
        cache.expire(now);
        if let Some(snapshot) = cache.ready.get(&key) {
            return Ok(ExportLookup::Ready(Arc::clone(snapshot)));
        }
        if cache.building.contains(&key) || cache.building.len() >= MAX_ACTIVE {
            return Err(exhausted());
        }
        cache.building.insert(key.clone());
        #[cfg(test)]
        {
            cache.builds_started += 1;
        }
        Ok(ExportLookup::Build(ExportBuild {
            runtime: self,
            key,
            max_wire_bytes: request.limits.max_wire_bytes,
        }))
    }

    #[cfg(test)]
    pub fn cache_builds_started(&self) -> u64 {
        self.cache.lock().expect("test export cache").builds_started
    }
}

impl ExportBuild<'_> {
    /// Only the caller's fully validated, stably encoded export may be passed
    /// here. Hash once before locking; neither I/O nor callbacks run in a lock.
    pub fn finish(self, wire: String) -> HostResult<Arc<ExportSnapshot>> {
        if wire.is_empty() || wire.len() > self.max_wire_bytes || wire.len() > MAX_CACHE_BYTES {
            return Err(HostError::InvalidFilter(
                "connector-state snapshot exceeds its bounds".to_owned(),
            ));
        }
        let digest = blake3::hash(wire.as_bytes()).to_hex().to_string();
        let mut cache = self.runtime.cache.lock().map_err(|_| unavailable())?;
        if !cache.building.contains(&self.key) {
            return Err(unavailable());
        }
        // Stamp publication while serialized with other insertions. An older
        // builder delayed before this lock must not expire a newer snapshot
        // by presenting its earlier construction time as the current clock.
        let snapshot = Arc::new(ExportSnapshot {
            digest,
            wire,
            created_at: Instant::now(),
        });
        cache.insert(self.key.clone(), Arc::clone(&snapshot));
        drop(cache);
        Ok(snapshot)
    }
}

impl Drop for ExportBuild<'_> {
    fn drop(&mut self) {
        let mut cache = match self.runtime.cache.lock() {
            Ok(cache) => cache,
            Err(poisoned) => poisoned.into_inner(),
        };
        cache.building.remove(&self.key);
    }
}

/// Owning a permit is necessary but never sufficient authority to transfer
/// state. Grant expiry and peer continuity are still checked by the caller.
pub struct TransferPermit<'a> {
    runtime: &'a TransferRuntime,
    peer: String,
    limits: ConnectorStateTransferLimits,
}

impl TransferPermit<'_> {
    /// Internal helpers cannot use another service's or another-sized permit.
    /// This checks resource ownership only, never grant or transport authority.
    pub fn check(
        &self,
        runtime: &TransferRuntime,
        peer: &str,
        limits: ConnectorStateTransferLimits,
    ) -> HostResult<()> {
        if !std::ptr::eq(self.runtime, runtime) || self.peer != peer || self.limits != limits {
            return Err(unavailable());
        }
        // A failure discovered after admission also fences internal reuse.
        drop(runtime.lock()?);
        Ok(())
    }
}

impl Drop for TransferPermit<'_> {
    fn drop(&mut self) {
        // Cleanup must not panic during unwinding. Recover the counters, but
        // leave a poisoned mutex poisoned so future admission stays refused.
        let mut state = match self.runtime.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        let next_peer = state
            .peers
            .get(&self.peer)
            .and_then(|count| count.checked_sub(1));
        let next_usage = state.usage.release(self.limits);
        let (Some(next_peer), Some(next_usage)) = (next_peer, next_usage) else {
            state.failed = true;
            return;
        };
        if next_peer == 0 {
            state.peers.remove(&self.peer);
        } else {
            state.peers.insert(self.peer.clone(), next_peer);
        }
        state.usage = next_usage;
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::task::{Context, Poll, Wake, Waker};

    use super::*;

    fn small() -> ConnectorStateTransferLimits {
        ConnectorStateTransferLimits {
            max_objects: 1,
            max_canonical_bytes: 1,
            max_wire_bytes: 1,
        }
    }

    fn empty(runtime: &TransferRuntime) {
        let state = runtime.lock().unwrap();
        assert_eq!(state.usage, Usage::default());
        assert!(state.peers.is_empty());
    }

    #[fcp_async_core::runtime::test]
    async fn cancelled_source_reader_holds_capacity_until_its_worker_exits() {
        use futures_util::future::{Either, select};
        use std::sync::mpsc;

        let runtime = TransferRuntime::default();
        let (entered, started) = oneshot::channel();
        let (release, released) = mpsc::channel();
        let mut pending = Box::pin(runtime.refresh_source(move || {
            entered.send(()).unwrap();
            released.recv_timeout(Duration::from_secs(5)).unwrap();
            Ok(())
        }));
        assert!(matches!(
            select(started, pending.as_mut()).await,
            Either::Left((Ok(()), _))
        ));
        drop(pending);
        assert_eq!(runtime.source_readers.load(Ordering::Acquire), 1);
        let (_, completed_view) = runtime.refresh_source(|| Ok(())).await.unwrap();
        assert_eq!(runtime.source_readers.load(Ordering::Acquire), 2);
        let called = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&called);
        assert!(
            runtime
                .refresh_source(move || {
                    observed.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .await
                .is_err()
        );
        assert_eq!(called.load(Ordering::SeqCst), 0, "saturation cannot start I/O");
        release.send(()).unwrap();
        drop(completed_view);
        let deadline = Instant::now() + Duration::from_secs(5);
        while runtime.source_readers.load(Ordering::Acquire) != 0 {
            assert!(Instant::now() < deadline, "reader slot was leaked");
            fcp_async_core::time::sleep(Duration::from_millis(5)).await;
        }
        let (_, permit) = runtime.refresh_source(|| Ok(())).await.unwrap();
        drop(permit);
        assert_eq!(runtime.source_readers.load(Ordering::Acquire), 0);
    }

    #[fcp_async_core::runtime::test]
    async fn source_reader_failure_and_panic_release_capacity() {
        let runtime = TransferRuntime::default();
        assert!(
            runtime
                .refresh_source(|| Err::<(), _>(HostError::Unavailable("fixture".to_owned())))
                .await
                .is_err()
        );
        assert_eq!(runtime.source_readers.load(Ordering::Acquire), 0);
        assert!(
            runtime
                .refresh_source(|| -> HostResult<()> { panic!("fixture reader panic") })
                .await
                .is_err()
        );
        // Sender closure can wake the receiver while the worker is still
        // unwinding its captured permit. Capacity stays charged until then.
        let deadline = Instant::now() + Duration::from_secs(5);
        while runtime.source_readers.load(Ordering::Acquire) != 0 {
            assert!(Instant::now() < deadline, "panicked reader leaked capacity");
            fcp_async_core::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[test]
    fn per_peer_admission_is_atomic_and_drop_restores_capacity() {
        let runtime = TransferRuntime::default();
        let first = runtime.admit("a", small()).unwrap();
        let second = runtime.admit("a", small()).unwrap();
        let before = runtime.lock().unwrap().usage;
        assert!(runtime.admit("a", small()).is_err());
        assert_eq!(runtime.lock().unwrap().usage, before);
        let other = runtime.admit("b", small()).unwrap();
        drop(first);
        let replacement = runtime.admit("a", small()).unwrap();
        drop((second, other, replacement));
        empty(&runtime);
    }

    #[test]
    fn service_slot_limit_bounds_active_peer_metadata() {
        let runtime = TransferRuntime::default();
        let permits: Vec<_> = (0..MAX_ACTIVE)
            .map(|n| runtime.admit(&n.to_string(), small()).unwrap())
            .collect();
        assert!(runtime.admit("new-peer", small()).is_err());
        assert_eq!(runtime.lock().unwrap().peers.len(), MAX_ACTIVE);
        drop(permits);
        empty(&runtime);
    }

    #[test]
    fn canonical_wire_and_object_budgets_are_independent() {
        for dimension in 0..3 {
            let runtime = TransferRuntime::default();
            let mut limits = small();
            let count = match dimension {
                0 => {
                    limits.max_canonical_bytes = 4 * 1024 * 1024;
                    4
                }
                1 => {
                    limits.max_wire_bytes = 4 * 1024 * 1024;
                    4
                }
                _ => {
                    limits.max_objects = 4096;
                    2
                }
            };
            let mut permits: Vec<_> = (0..count)
                .map(|n| runtime.admit(&n.to_string(), limits).unwrap())
                .collect();
            let before = runtime.lock().unwrap().usage;
            assert!(runtime.admit("extra", small()).is_err());
            assert_eq!(runtime.lock().unwrap().usage, before);
            drop(permits.pop());
            let next = runtime.admit("extra", small()).unwrap();
            drop((permits, next));
            empty(&runtime);
        }
        assert!(bounded_add(usize::MAX, 1, usize::MAX).is_err());
    }

    #[test]
    fn invalid_reservations_do_not_grow_state() {
        let runtime = TransferRuntime::default();
        assert!(runtime.admit("", small()).is_err());
        assert!(
            runtime
                .admit(
                    "peer",
                    ConnectorStateTransferLimits {
                        max_objects: 0,
                        ..small()
                    }
                )
                .is_err()
        );
        assert!(
            runtime
                .admit(
                    "peer",
                    ConnectorStateTransferLimits {
                        max_wire_bytes: usize::MAX,
                        ..small()
                    }
                )
                .is_err()
        );
        empty(&runtime);
    }

    #[test]
    fn dropping_a_pending_future_releases_its_reservation() {
        struct Noop;
        impl Wake for Noop {
            fn wake(self: Arc<Self>) {}
        }
        let runtime = TransferRuntime::default();
        let mut future = Box::pin(async {
            let _permit = runtime.admit("peer", small()).unwrap();
            std::future::pending::<()>().await;
        });
        let waker = Waker::from(Arc::new(Noop));
        assert_eq!(
            future.as_mut().poll(&mut Context::from_waker(&waker)),
            Poll::Pending
        );
        assert_eq!(runtime.active(), 1);
        drop(future);
        empty(&runtime);
    }

    #[test]
    fn unwinding_outside_the_lock_releases_the_permit() {
        let runtime = TransferRuntime::default();
        assert!(
            std::panic::catch_unwind(|| {
                let _permit = runtime.admit("peer", small()).unwrap();
                panic!("fixture future panicked");
            })
            .is_err()
        );
        empty(&runtime);
    }

    #[test]
    fn poison_never_turns_cleanup_into_new_admission() {
        let runtime = TransferRuntime::default();
        let permit = runtime.admit("peer", small()).unwrap();
        assert!(
            std::panic::catch_unwind(|| {
                let _lock = runtime.state.lock().unwrap();
                panic!("fixture poisoned state");
            })
            .is_err()
        );
        drop(permit);
        assert!(runtime.admit("peer", small()).is_err());
        let state = runtime.state.lock().err().unwrap().into_inner();
        assert_eq!(state.usage, Usage::default());
        assert!(state.peers.is_empty());
    }

    #[test]
    fn concurrent_requests_cannot_exceed_service_slots() {
        let runtime = TransferRuntime::default();
        let workers = MAX_ACTIVE * 2;
        let start = Barrier::new(workers + 1);
        let admitted = Barrier::new(workers + 1);
        let release = Barrier::new(workers + 1);
        let successes = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for n in 0..workers {
                let (runtime, start, admitted, release, successes) =
                    (&runtime, &start, &admitted, &release, &successes);
                scope.spawn(move || {
                    start.wait();
                    let permit = runtime.admit(&n.to_string(), small()).ok();
                    if permit.is_some() {
                        successes.fetch_add(1, Ordering::SeqCst);
                    }
                    admitted.wait();
                    release.wait();
                    drop(permit);
                });
            }
            start.wait();
            admitted.wait();
            let count = successes.load(Ordering::SeqCst);
            let active = runtime.active();
            // Release workers before asserting so a failure cannot deadlock
            // the scoped-thread join and conceal the original assertion.
            release.wait();
            assert_eq!(count, MAX_ACTIVE);
            assert_eq!(active, MAX_ACTIVE);
        });
        empty(&runtime);
    }

    fn export_request(grant: &str) -> ConnectorStateExportRequest {
        ConnectorStateExportRequest {
            grant_id: grant.to_owned(),
            scope: super::super::ConnectorStateTransferScope {
                connector_id: fcp_kernel::ConnectorId::from_static("slack:chat:v1"),
                zone_id: fcp_kernel::ZoneId::work(),
                instance_id: None,
            },
            root_object_id: fcp_kernel::ObjectId::from_bytes([1; 32]),
            limits: small(),
        }
    }

    fn build<'a>(
        runtime: &'a TransferRuntime,
        permit: &'a TransferPermit<'_>,
        request: &ConnectorStateExportRequest,
    ) -> ExportBuild<'a> {
        match runtime.begin_export(permit, request).unwrap() {
            ExportLookup::Build(build) => build,
            ExportLookup::Ready(_) => panic!("expected a cache miss"),
        }
    }

    #[test]
    fn immutable_snapshots_are_reused_without_extending_their_age() {
        let runtime = TransferRuntime::default();
        let request = export_request("grant");
        let permit = runtime.admit("peer", request.limits).unwrap();
        let original = build(&runtime, &permit, &request)
            .finish("x".to_owned())
            .unwrap();
        let earlier_sample = original
            .created_at
            .checked_sub(Duration::from_nanos(1))
            .unwrap();
        let ExportLookup::Ready(newer_publication) = runtime
            .begin_export_at(&permit, &request, earlier_sample)
            .unwrap()
        else {
            panic!(
                "a sample taken before cache-lock acquisition cannot expire a newer publication"
            );
        };
        assert!(Arc::ptr_eq(&original, &newer_publication));
        let before_expiry = original.created_at + CACHE_MAX_AGE - Duration::from_nanos(1);
        let ExportLookup::Ready(reused) = runtime
            .begin_export_at(&permit, &request, before_expiry)
            .unwrap()
        else {
            panic!("snapshot must remain available before its fixed expiry");
        };
        assert!(Arc::ptr_eq(&original, &reused));
        assert_eq!(reused.digest(), blake3::hash(b"x").to_hex().as_str());
        assert!(matches!(
            runtime
                .begin_export_at(&permit, &request, original.created_at + CACHE_MAX_AGE)
                .unwrap(),
            ExportLookup::Build(_)
        ));
        assert_eq!(runtime.cache.lock().unwrap().bytes, 0);
        assert_eq!(runtime.cache_builds_started(), 2);
    }

    #[test]
    fn cancellation_or_failed_construction_never_pins_an_export_key() {
        let runtime = TransferRuntime::default();
        let request = export_request("grant");
        let permit = runtime.admit("peer", request.limits).unwrap();
        drop(build(&runtime, &permit, &request));
        assert!(
            build(&runtime, &permit, &request)
                .finish("too long".to_owned())
                .is_err()
        );
        assert!(runtime.cache.lock().unwrap().ready.is_empty());
        assert!(runtime.cache.lock().unwrap().building.is_empty());
        assert_eq!(
            build(&runtime, &permit, &request)
                .finish("x".to_owned())
                .unwrap()
                .wire(),
            "x"
        );
        assert!(runtime.cache.lock().unwrap().building.is_empty());
    }

    #[test]
    fn same_export_has_one_builder_and_requires_a_matching_permit() {
        let runtime = TransferRuntime::default();
        let other = TransferRuntime::default();
        let request = export_request("grant");
        let first = runtime.admit("peer", request.limits).unwrap();
        let second = runtime.admit("peer", request.limits).unwrap();
        let builder = build(&runtime, &first, &request);
        assert!(runtime.begin_export(&second, &request).is_err());
        assert!(other.begin_export(&first, &request).is_err());
        assert!(first.check(&runtime, "other-peer", request.limits).is_err());
        let mut larger = request.clone();
        larger.limits.max_wire_bytes = 2;
        assert!(runtime.begin_export(&first, &larger).is_err());
        let original = builder.finish("x".to_owned()).unwrap();
        let ExportLookup::Ready(cached) = runtime.begin_export(&second, &request).unwrap() else {
            panic!("second request must reuse the completed snapshot");
        };
        assert!(Arc::ptr_eq(&original, &cached));
        assert_eq!(runtime.cache_builds_started(), 1);
    }

    #[test]
    fn snapshot_keys_bind_peer_root_scope_grant_and_every_limit() {
        let runtime = TransferRuntime::default();
        let request = export_request("grant");
        let permit = runtime.admit("peer", request.limits).unwrap();
        build(&runtime, &permit, &request)
            .finish("x".to_owned())
            .unwrap();
        let original = serde_json::to_value(&request).unwrap();
        for (pointer, value) in [
            ("/grant_id", serde_json::json!("other-grant")),
            ("/root_object_id", serde_json::json!("2".repeat(64))),
            ("/scope/zone_id", serde_json::json!("z:private")),
            (
                "/scope/connector_id",
                serde_json::json!("github:request_response:v1"),
            ),
            ("/limits/max_objects", serde_json::json!(2)),
            ("/limits/max_canonical_bytes", serde_json::json!(2)),
            ("/limits/max_wire_bytes", serde_json::json!(2)),
        ] {
            let mut value_copy = original.clone();
            *value_copy.pointer_mut(pointer).unwrap() = value;
            let different: ConnectorStateExportRequest =
                serde_json::from_value(value_copy).unwrap();
            let other_permit = runtime.admit("peer", different.limits).unwrap();
            drop(build(&runtime, &other_permit, &different));
        }
        let mut instance = request.clone();
        instance.scope.instance_id = Some(fcp_kernel::InstanceId::new());
        drop(build(&runtime, &permit, &instance));
        let other_peer = runtime.admit("other-peer", request.limits).unwrap();
        drop(build(&runtime, &other_peer, &request));
        let other_service = TransferRuntime::default();
        let other_permit = other_service.admit("peer", request.limits).unwrap();
        drop(build(&other_service, &other_permit, &request));
    }

    #[test]
    fn snapshot_cache_evicts_to_both_byte_and_entry_budgets() {
        for bytes in [1, 4 * 1024 * 1024] {
            let runtime = TransferRuntime::default();
            for index in 0..=MAX_CACHE_ENTRIES {
                let mut request = export_request(&format!("grant-{index}"));
                request.limits.max_wire_bytes = bytes;
                let permit = runtime.admit("peer", request.limits).unwrap();
                build(&runtime, &permit, &request)
                    .finish("x".repeat(bytes))
                    .unwrap();
                let cache = runtime.cache.lock().unwrap();
                assert!(cache.ready.len() <= MAX_CACHE_ENTRIES);
                assert!(cache.bytes <= MAX_CACHE_BYTES);
                assert_eq!(
                    cache.bytes,
                    cache
                        .ready
                        .values()
                        .map(|snapshot| snapshot.wire.len())
                        .sum::<usize>()
                );
            }
            let expected_entries = MAX_CACHE_ENTRIES.min(MAX_CACHE_BYTES / bytes);
            assert_eq!(runtime.cache.lock().unwrap().ready.len(), expected_entries);
            empty(&runtime);
        }
    }

    #[test]
    fn a_poisoned_cache_never_returns_previously_valid_bytes() {
        let runtime = TransferRuntime::default();
        let request = export_request("grant");
        let permit = runtime.admit("peer", request.limits).unwrap();
        build(&runtime, &permit, &request)
            .finish("x".to_owned())
            .unwrap();
        assert!(
            std::panic::catch_unwind(|| {
                let _lock = runtime.cache.lock().unwrap();
                panic!("fixture poisoned export cache");
            })
            .is_err()
        );
        assert!(runtime.begin_export(&permit, &request).is_err());
        drop(permit);
        empty(&runtime);
    }
}
