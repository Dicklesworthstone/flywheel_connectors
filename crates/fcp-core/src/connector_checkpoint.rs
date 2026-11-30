//! Bounded checkpoint custody for a local, same-deployment connector handoff.
//!
//! These messages connect the standard checkpoint and restore methods to real
//! connector state. They do not grant a lease, authenticate a peer, or activate
//! a replica. The authenticated host binds the entire managed deployment,
//! durably retains the checkpoint, and proves the exact source process exited
//! before restoring a fresh instance.
//!
//! A successful checkpoint stops all new externally visible work, completes or
//! safely checkpoints admitted work, and retains exclusive writer custody until
//! shutdown. A successful restore durably installs the state and retains that
//! custody while paused. Configure, handshake and restore must not start
//! autonomous work; only a subsequently admitted invoke or subscription may do
//! so. A connector that cannot meet these conditions must reject the methods.

use std::fmt;
use std::io::{self, Write};

use fcp_cbor::{CanonicalSerializer, SchemaId};
use semver::Version;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::{ConnectorId, InstanceId, ObjectId, ZoneId, validate_canonical_id};

/// Version of the standard local connector checkpoint contract.
pub const CONNECTOR_CHECKPOINT_VERSION: u32 = 1;
/// Maximum JSON size of a complete checkpoint, including its identity.
pub const MAX_CONNECTOR_CHECKPOINT_BYTES: usize = 64 * 1024;
/// Maximum JSON message size, allowing a restore request to wrap a checkpoint.
pub const MAX_CONNECTOR_CHECKPOINT_MESSAGE_BYTES: usize = MAX_CONNECTOR_CHECKPOINT_BYTES + 1024;
/// Maximum total budget accepted for one checkpoint or restore request.
pub const MAX_CONNECTOR_CHECKPOINT_DEADLINE_MS: u64 = 30_000;
/// Host-injected digest of the original managed deployment configuration.
pub const CONNECTOR_HANDOFF_DEPLOYMENT_DIGEST_ENV: &str = "FCP_CHECKPOINT_DEPLOYMENT_DIGEST";
/// Host-injected checkpoint identity that a fresh candidate must restore.
///
/// Presence requires a paused startup. The value is the checkpoint ObjectId
/// string, not permission to acquire a writer lease or begin external work.
pub const CONNECTOR_HANDOFF_RESTORE_ID_ENV: &str = "FCP_CHECKPOINT_RESTORE_ID";

/// Invalid or inconsistent local checkpoint messages.
///
/// Error messages deliberately exclude state, credentials and raw wire input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConnectorCheckpointError {
    /// The protocol version is not implemented.
    #[error("unsupported connector checkpoint version")]
    UnsupportedVersion,
    /// The deployment binding is not a lowercase, 32-byte hexadecimal digest.
    #[error("checkpoint deployment digest must contain 64 lowercase hexadecimal digits")]
    InvalidDeploymentDigest,
    /// The custody identity was not freshly assigned by the host.
    #[error("checkpoint custody identity must not be nil")]
    InvalidCustody,
    /// The requested budget is zero or exceeds the protocol maximum.
    #[error("checkpoint deadline must be between 1 and 30000 milliseconds")]
    InvalidDeadline,
    /// The schema name is not a bounded canonical identifier.
    #[error("checkpoint state schema must be a canonical identifier")]
    InvalidStateSchema,
    /// A source has not attested that all work is quiesced.
    #[error("checkpoint source has not reached quiescence")]
    NotQuiesced,
    /// The actor does not retain exclusive custody of the state writer.
    #[error("checkpoint handoff requires exclusive writer custody")]
    WriterNotExclusive,
    /// A restored actor has already started work.
    #[error("restored connector must remain paused until separately admitted work")]
    NotPaused,
    /// Restoring the old source is not a fresh-instance handoff.
    #[error("checkpoint restore requires a fresh connector instance")]
    SameInstance,
    /// The connector, zone or managed deployment differs.
    #[error("checkpoint deployment binding does not match the selected connector")]
    BindingMismatch,
    /// A response belongs to another durable custody attempt.
    #[error("checkpoint custody identity does not match the selected handoff")]
    CustodyMismatch,
    /// A request or response belongs to another runtime instance.
    #[error("checkpoint instance does not match the selected runtime")]
    InstanceMismatch,
    /// The complete checkpoint bytes do not match their content identity.
    #[error("checkpoint content identity does not match its state and bindings")]
    CheckpointMismatch,
    /// The encoded request, response or state exceeds a fixed protocol limit.
    #[error("connector checkpoint message exceeds its {max_bytes}-byte limit")]
    TooLarge {
        /// Applicable encoded-byte limit.
        max_bytes: usize,
    },
    /// JSON syntax, fields or field types are invalid.
    #[error("invalid connector checkpoint message encoding")]
    InvalidEncoding,
    /// The state cannot be represented by the canonical FCP serializer.
    #[error("connector checkpoint state cannot be canonically encoded")]
    CanonicalEncoding,
}

/// Exact deployment scope selected by the authenticated host.
///
/// The deployment digest must cover all managed settings that can change state
/// meaning or authority: credentials, arguments, state root, executable pin,
/// manifest, zone and policy. Runtime-injected handoff variables are excluded.
/// The connector compares this binding with its host-injected startup context;
/// accepting an arbitrary binding supplied in the request is insufficient.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorCheckpointBinding {
    /// Connector identity from the admitted deployment.
    pub connector_id: ConnectorId,
    /// The single zone in which the runtime owns this state.
    pub zone_id: ZoneId,
    /// Lowercase hexadecimal digest of the complete managed deployment.
    pub deployment_digest: String,
}

impl ConnectorCheckpointBinding {
    /// Validate the fixed-format deployment digest.
    ///
    /// # Errors
    /// Returns an error if the digest is not 64 lowercase hexadecimal digits.
    pub fn validate(&self) -> Result<(), ConnectorCheckpointError> {
        if self.deployment_digest.len() != 64
            || !self
                .deployment_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ConnectorCheckpointError::InvalidDeploymentDigest);
        }
        Ok(())
    }
}

/// Begin a bounded quiesce and checkpoint of the exact running source.
///
/// Repeating the same custody request after success must return the same
/// checkpoint. A timeout must not reopen admission or silently release writer
/// custody. The host retains the same custody id while reconciling a retry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorCheckpointRequest {
    /// Expected connector, zone and immutable managed deployment.
    pub binding: ConnectorCheckpointBinding,
    /// Host-assigned identity of the durably recorded handoff attempt.
    pub custody_id: Uuid,
    /// Instance from the authenticated source handshake.
    pub source_instance_id: InstanceId,
    /// Remaining total request budget, in milliseconds.
    pub deadline_ms: u64,
}

impl ConnectorCheckpointRequest {
    /// Validate the request before quiescing or touching connector state.
    ///
    /// # Errors
    /// Rejects invalid deployment digests, nil custody identities and invalid deadlines.
    pub fn validate(&self) -> Result<(), ConnectorCheckpointError> {
        self.binding.validate()?;
        validate_custody(self.custody_id)?;
        validate_deadline(self.deadline_ms)
    }

    /// Bind the request to independently established startup and session state.
    ///
    /// # Errors
    /// Rejects malformed requests or a different deployment or source instance.
    pub fn validate_for(
        &self,
        binding: &ConnectorCheckpointBinding,
        source_instance_id: &InstanceId,
    ) -> Result<(), ConnectorCheckpointError> {
        self.validate()?;
        if self.binding != *binding {
            return Err(ConnectorCheckpointError::BindingMismatch);
        }
        if self.source_instance_id != *source_instance_id {
            return Err(ConnectorCheckpointError::InstanceMismatch);
        }
        Ok(())
    }

    /// Decode a bounded wire request and validate its invariant fields.
    ///
    /// # Errors
    /// Rejects oversized, malformed or invalid checkpoint requests.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, ConnectorCheckpointError> {
        let request: Self = decode_message(bytes)?;
        request.validate()?;
        Ok(request)
    }

    /// Validate decoded transport parameters without an unbounded encoding.
    ///
    /// # Errors
    /// Rejects oversized, malformed or invalid checkpoint requests.
    pub fn from_value(value: Value) -> Result<Self, ConnectorCheckpointError> {
        let request: Self = decode_value(value)?;
        request.validate()?;
        Ok(request)
    }
}

/// Durable state and the complete identity of its quiesced source.
///
/// The content id detects corruption and binds this local envelope. It is an
/// unkeyed transport digest, not a signed mesh object or execution authority.
/// The host must authenticate the source and retain its own durable custody.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorCheckpoint {
    /// Checkpoint protocol version.
    pub version: u32,
    /// Exact managed deployment scope.
    pub binding: ConnectorCheckpointBinding,
    /// Host-assigned durable custody attempt.
    pub custody_id: Uuid,
    /// Source runtime that produced the checkpoint.
    pub source_instance_id: InstanceId,
    /// Connector-defined versioned schema for the opaque state.
    pub state_schema: String,
    /// Durable cursor, deduplication and replay state, including its lineage.
    pub state: Value,
    /// Attests that all externally visible work has reached a safe boundary.
    pub quiesced: bool,
    /// Attests that the source retains the exclusive writer until exact exit.
    pub writer_exclusive: bool,
    /// Canonical schema-bound content digest of every preceding field.
    pub checkpoint_id: ObjectId,
}

impl fmt::Debug for ConnectorCheckpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectorCheckpoint")
            .field("version", &self.version)
            .field("binding", &self.binding)
            .field("custody_id", &self.custody_id)
            .field("source_instance_id", &self.source_instance_id)
            .field("state_schema", &self.state_schema)
            .field("quiesced", &self.quiesced)
            .field("writer_exclusive", &self.writer_exclusive)
            .field("checkpoint_id", &self.checkpoint_id)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct CheckpointContent<'a> {
    version: u32,
    binding: &'a ConnectorCheckpointBinding,
    custody_id: Uuid,
    source_instance_id: &'a InstanceId,
    state_schema: &'a str,
    state: &'a Value,
    quiesced: bool,
    writer_exclusive: bool,
}

impl ConnectorCheckpoint {
    /// Construct a checkpoint after durable quiescence and writer retention.
    ///
    /// This records the caller's attestation; it cannot itself flush a
    /// connector, prove a side effect or acquire a writer lock.
    ///
    /// # Errors
    /// Rejects an invalid request, schema or oversized state, or failed canonical encoding.
    pub fn new(
        request: &ConnectorCheckpointRequest,
        state_schema: impl Into<String>,
        state: Value,
    ) -> Result<Self, ConnectorCheckpointError> {
        request.validate()?;
        let mut checkpoint = Self {
            version: CONNECTOR_CHECKPOINT_VERSION,
            binding: request.binding.clone(),
            custody_id: request.custody_id,
            source_instance_id: request.source_instance_id.clone(),
            state_schema: state_schema.into(),
            state,
            quiesced: true,
            writer_exclusive: true,
            checkpoint_id: ObjectId::from_bytes([0; 32]),
        };
        checkpoint.validate_fields()?;
        checkpoint.checkpoint_id = checkpoint.content_id()?;
        Ok(checkpoint)
    }

    fn validate_fields(&self) -> Result<(), ConnectorCheckpointError> {
        if self.version != CONNECTOR_CHECKPOINT_VERSION {
            return Err(ConnectorCheckpointError::UnsupportedVersion);
        }
        self.binding.validate()?;
        validate_custody(self.custody_id)?;
        validate_canonical_id(&self.state_schema)
            .map_err(|_| ConnectorCheckpointError::InvalidStateSchema)?;
        if !self.quiesced {
            return Err(ConnectorCheckpointError::NotQuiesced);
        }
        if !self.writer_exclusive {
            return Err(ConnectorCheckpointError::WriterNotExclusive);
        }
        require_encoded_size(self, MAX_CONNECTOR_CHECKPOINT_BYTES)
    }

    fn content_id(&self) -> Result<ObjectId, ConnectorCheckpointError> {
        let content = CheckpointContent {
            version: self.version,
            binding: &self.binding,
            custody_id: self.custody_id,
            source_instance_id: &self.source_instance_id,
            state_schema: &self.state_schema,
            state: &self.state,
            quiesced: self.quiesced,
            writer_exclusive: self.writer_exclusive,
        };
        let schema = SchemaId::new("fcp.connector", "CheckpointCustody", Version::new(1, 0, 0));
        let bytes = CanonicalSerializer::serialize(&content, &schema)
            .map_err(|_| ConnectorCheckpointError::CanonicalEncoding)?;
        Ok(ObjectId::from_unscoped_bytes(&bytes))
    }

    /// Verify the bounds, source attestations and complete content identity.
    ///
    /// # Errors
    /// Rejects invalid fields, missing custody guarantees or a mismatched content digest.
    pub fn validate(&self) -> Result<(), ConnectorCheckpointError> {
        self.validate_fields()?;
        if self.content_id()? != self.checkpoint_id {
            return Err(ConnectorCheckpointError::CheckpointMismatch);
        }
        Ok(())
    }

    /// Verify this response belongs to the selected source and custody attempt.
    ///
    /// # Errors
    /// Rejects invalid messages or mismatched deployment, custody or source identities.
    pub fn validate_for(
        &self,
        request: &ConnectorCheckpointRequest,
    ) -> Result<(), ConnectorCheckpointError> {
        request.validate()?;
        self.validate()?;
        if self.binding != request.binding {
            return Err(ConnectorCheckpointError::BindingMismatch);
        }
        if self.custody_id != request.custody_id {
            return Err(ConnectorCheckpointError::CustodyMismatch);
        }
        if self.source_instance_id != request.source_instance_id {
            return Err(ConnectorCheckpointError::InstanceMismatch);
        }
        Ok(())
    }

    /// Decode and verify a checkpoint before accepting custody or restoring it.
    ///
    /// # Errors
    /// Rejects oversized or malformed input and any invalid checkpoint invariant.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, ConnectorCheckpointError> {
        if bytes.len() > MAX_CONNECTOR_CHECKPOINT_BYTES {
            return Err(ConnectorCheckpointError::TooLarge {
                max_bytes: MAX_CONNECTOR_CHECKPOINT_BYTES,
            });
        }
        let checkpoint: Self = decode_message(bytes)?;
        checkpoint.validate()?;
        Ok(checkpoint)
    }

    /// Verify a decoded checkpoint, including its encoded byte bound.
    ///
    /// # Errors
    /// Rejects oversized or malformed input and any invalid checkpoint invariant.
    pub fn from_value(value: Value) -> Result<Self, ConnectorCheckpointError> {
        require_encoded_size(&value, MAX_CONNECTOR_CHECKPOINT_BYTES)?;
        let checkpoint: Self = decode_value(value)?;
        checkpoint.validate()?;
        Ok(checkpoint)
    }
}

/// Restore exact durable state into a fresh, paused connector instance.
///
/// The host may send this only after committing custody and confirming the exact
/// source exited. A connector additionally verifies the startup restore-id pin
/// and the current session, then retains its state writer lock through startup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorRestoreRequest {
    /// Complete checkpoint already in durable host custody.
    pub checkpoint: ConnectorCheckpoint,
    /// Fresh runtime instance from its authenticated handshake.
    pub target_instance_id: InstanceId,
    /// Remaining total restore budget, in milliseconds.
    pub deadline_ms: u64,
}

impl ConnectorRestoreRequest {
    /// Validate exact checkpoint content and require a fresh target instance.
    ///
    /// # Errors
    /// Rejects invalid checkpoints, deadlines, oversized messages or reuse of the source.
    pub fn validate(&self) -> Result<(), ConnectorCheckpointError> {
        self.checkpoint.validate()?;
        validate_deadline(self.deadline_ms)?;
        if self.target_instance_id == self.checkpoint.source_instance_id {
            return Err(ConnectorCheckpointError::SameInstance);
        }
        require_encoded_size(self, MAX_CONNECTOR_CHECKPOINT_MESSAGE_BYTES)
    }

    /// Verify independently established deployment and fresh-session identity.
    ///
    /// # Errors
    /// Rejects invalid requests or a different deployment or target instance.
    pub fn validate_for(
        &self,
        binding: &ConnectorCheckpointBinding,
        target_instance_id: &InstanceId,
    ) -> Result<(), ConnectorCheckpointError> {
        self.validate()?;
        if self.checkpoint.binding != *binding {
            return Err(ConnectorCheckpointError::BindingMismatch);
        }
        if self.target_instance_id != *target_instance_id {
            return Err(ConnectorCheckpointError::InstanceMismatch);
        }
        Ok(())
    }

    /// Decode a bounded restore request before touching connector state.
    ///
    /// # Errors
    /// Rejects oversized or malformed input and any invalid restore invariant.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, ConnectorCheckpointError> {
        let request: Self = decode_message(bytes)?;
        request.validate()?;
        Ok(request)
    }

    /// Verify decoded restore parameters within the fixed wire limit.
    ///
    /// # Errors
    /// Rejects oversized or malformed input and any invalid restore invariant.
    pub fn from_value(value: Value) -> Result<Self, ConnectorCheckpointError> {
        let request: Self = decode_value(value)?;
        request.validate()?;
        Ok(request)
    }
}

/// Exact receipt for durable restoration into an exclusive, paused writer.
///
/// A successful receipt never grants execution authority. The host must still
/// verify current lifecycle intent and publish its guarded activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorRestoreReceipt {
    /// Checkpoint protocol version.
    pub version: u32,
    /// Exact state and source identity that was restored.
    pub checkpoint_id: ObjectId,
    /// Exact unchanged managed deployment.
    pub binding: ConnectorCheckpointBinding,
    /// Durable host custody attempt.
    pub custody_id: Uuid,
    /// Retired runtime that produced the checkpoint.
    pub source_instance_id: InstanceId,
    /// Fresh runtime now retaining state writer custody.
    pub target_instance_id: InstanceId,
    /// Attests that no autonomous or externally visible work has started.
    pub paused: bool,
    /// Attests that the target retains exclusive writer custody.
    pub writer_exclusive: bool,
}

impl ConnectorRestoreReceipt {
    /// Record successful durable restoration, writer custody and paused startup.
    ///
    /// The connector must establish those facts before constructing this receipt.
    ///
    /// # Errors
    /// Rejects a restore request with invalid content, scope, instance or deadline.
    pub fn new(request: &ConnectorRestoreRequest) -> Result<Self, ConnectorCheckpointError> {
        request.validate()?;
        Ok(Self {
            version: CONNECTOR_CHECKPOINT_VERSION,
            checkpoint_id: request.checkpoint.checkpoint_id,
            binding: request.checkpoint.binding.clone(),
            custody_id: request.checkpoint.custody_id,
            source_instance_id: request.checkpoint.source_instance_id.clone(),
            target_instance_id: request.target_instance_id.clone(),
            paused: true,
            writer_exclusive: true,
        })
    }

    /// Validate receipt invariants without granting execution authority.
    ///
    /// # Errors
    /// Rejects invalid scope or versions and missing paused or exclusive custody guarantees.
    pub fn validate(&self) -> Result<(), ConnectorCheckpointError> {
        if self.version != CONNECTOR_CHECKPOINT_VERSION {
            return Err(ConnectorCheckpointError::UnsupportedVersion);
        }
        self.binding.validate()?;
        validate_custody(self.custody_id)?;
        if self.source_instance_id == self.target_instance_id {
            return Err(ConnectorCheckpointError::SameInstance);
        }
        if !self.paused {
            return Err(ConnectorCheckpointError::NotPaused);
        }
        if !self.writer_exclusive {
            return Err(ConnectorCheckpointError::WriterNotExclusive);
        }
        require_encoded_size(self, MAX_CONNECTOR_CHECKPOINT_MESSAGE_BYTES)
    }

    /// Match every receipt binding to the exact requested restore.
    ///
    /// # Errors
    /// Rejects invalid messages or any mismatch in checkpoint, scope, custody or instances.
    pub fn validate_for(
        &self,
        request: &ConnectorRestoreRequest,
    ) -> Result<(), ConnectorCheckpointError> {
        request.validate()?;
        self.validate()?;
        if self.checkpoint_id != request.checkpoint.checkpoint_id {
            return Err(ConnectorCheckpointError::CheckpointMismatch);
        }
        if self.binding != request.checkpoint.binding {
            return Err(ConnectorCheckpointError::BindingMismatch);
        }
        if self.custody_id != request.checkpoint.custody_id {
            return Err(ConnectorCheckpointError::CustodyMismatch);
        }
        if self.source_instance_id != request.checkpoint.source_instance_id
            || self.target_instance_id != request.target_instance_id
        {
            return Err(ConnectorCheckpointError::InstanceMismatch);
        }
        Ok(())
    }

    /// Decode a bounded receipt and check its invariant fields.
    ///
    /// # Errors
    /// Rejects oversized or malformed input and any invalid receipt invariant.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, ConnectorCheckpointError> {
        let receipt: Self = decode_message(bytes)?;
        receipt.validate()?;
        Ok(receipt)
    }

    /// Validate decoded transport receipts without exposing checkpoint state.
    ///
    /// # Errors
    /// Rejects oversized or malformed input and any invalid receipt invariant.
    pub fn from_value(value: Value) -> Result<Self, ConnectorCheckpointError> {
        let receipt: Self = decode_value(value)?;
        receipt.validate()?;
        Ok(receipt)
    }
}

fn validate_custody(custody_id: Uuid) -> Result<(), ConnectorCheckpointError> {
    if custody_id.is_nil() {
        return Err(ConnectorCheckpointError::InvalidCustody);
    }
    Ok(())
}

fn validate_deadline(deadline_ms: u64) -> Result<(), ConnectorCheckpointError> {
    if deadline_ms == 0 || deadline_ms > MAX_CONNECTOR_CHECKPOINT_DEADLINE_MS {
        return Err(ConnectorCheckpointError::InvalidDeadline);
    }
    Ok(())
}

/// Count encoded bytes without first allocating an arbitrarily large message.
struct BoundedJsonSize {
    remaining: usize,
    exceeded: bool,
}

impl Write for BoundedJsonSize {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.remaining {
            self.exceeded = true;
            return Err(io::Error::other("checkpoint encoding exceeds its limit"));
        }
        self.remaining -= bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn require_encoded_size(
    value: &impl Serialize,
    max_bytes: usize,
) -> Result<(), ConnectorCheckpointError> {
    let mut size = BoundedJsonSize {
        remaining: max_bytes,
        exceeded: false,
    };
    match serde_json::to_writer(&mut size, value) {
        Ok(()) => Ok(()),
        Err(_) if size.exceeded => Err(ConnectorCheckpointError::TooLarge { max_bytes }),
        Err(_) => Err(ConnectorCheckpointError::InvalidEncoding),
    }
}

fn decode_message<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ConnectorCheckpointError> {
    if bytes.len() > MAX_CONNECTOR_CHECKPOINT_MESSAGE_BYTES {
        return Err(ConnectorCheckpointError::TooLarge {
            max_bytes: MAX_CONNECTOR_CHECKPOINT_MESSAGE_BYTES,
        });
    }
    serde_json::from_slice(bytes).map_err(|_| ConnectorCheckpointError::InvalidEncoding)
}

fn decode_value<T: DeserializeOwned>(value: Value) -> Result<T, ConnectorCheckpointError> {
    require_encoded_size(&value, MAX_CONNECTOR_CHECKPOINT_MESSAGE_BYTES)?;
    serde_json::from_value(value).map_err(|_| ConnectorCheckpointError::InvalidEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request() -> ConnectorCheckpointRequest {
        ConnectorCheckpointRequest {
            binding: ConnectorCheckpointBinding {
                connector_id: ConnectorId::from_static("fcp.test.checkpoint:streaming:1.0.0"),
                zone_id: ZoneId::work(),
                deployment_digest: "ab".repeat(32),
            },
            custody_id: Uuid::from_u128(1),
            source_instance_id: "inst_source".parse().unwrap(),
            deadline_ms: 10_000,
        }
    }

    fn checkpoint() -> ConnectorCheckpoint {
        ConnectorCheckpoint::new(&request(), "fcp.test.cursor.v1", json!({"offset": 42})).unwrap()
    }

    fn restore_request() -> ConnectorRestoreRequest {
        ConnectorRestoreRequest {
            checkpoint: checkpoint(),
            target_instance_id: "inst_target".parse().unwrap(),
            deadline_ms: 10_000,
        }
    }

    #[test]
    fn checkpoint_and_restore_round_trip_preserve_exact_custody() {
        let request = request();
        let encoded = serde_json::to_vec(&request).unwrap();
        assert_eq!(
            ConnectorCheckpointRequest::from_slice(&encoded).unwrap(),
            request,
        );
        request
            .validate_for(&request.binding, &request.source_instance_id)
            .unwrap();
        let checkpoint = checkpoint();
        checkpoint.validate_for(&request).unwrap();
        let encoded = serde_json::to_vec(&checkpoint).unwrap();
        assert_eq!(
            ConnectorCheckpoint::from_slice(&encoded).unwrap(),
            checkpoint
        );
        let restore = restore_request();
        let encoded = serde_json::to_vec(&restore).unwrap();
        assert_eq!(
            ConnectorRestoreRequest::from_slice(&encoded).unwrap(),
            restore
        );
        restore
            .validate_for(&request.binding, &restore.target_instance_id)
            .unwrap();
        let receipt = ConnectorRestoreReceipt::new(&restore).unwrap();
        let encoded = serde_json::to_vec(&receipt).unwrap();
        let received = ConnectorRestoreReceipt::from_slice(&encoded).unwrap();
        received.validate_for(&restore).unwrap();
        assert_eq!(received, receipt);
    }

    #[test]
    fn canonical_identity_ignores_json_object_order_and_covers_nested_state() {
        let first = serde_json::from_str(r#"{"offset":42,"receipt":{"b":2,"a":1}}"#).unwrap();
        let second = serde_json::from_str(r#"{"receipt":{"a":1,"b":2},"offset":42}"#).unwrap();
        let first = ConnectorCheckpoint::new(&request(), "fcp.test.cursor.v1", first).unwrap();
        let second = ConnectorCheckpoint::new(&request(), "fcp.test.cursor.v1", second).unwrap();
        assert_eq!(first.checkpoint_id, second.checkpoint_id);
        let mut modified = second;
        modified.state["receipt"]["a"] = json!(9);
        assert_eq!(
            modified.validate(),
            Err(ConnectorCheckpointError::CheckpointMismatch)
        );
    }

    #[test]
    fn content_identity_binds_every_scope_and_source_field() {
        for field in 0..6 {
            let mut changed = checkpoint();
            match field {
                0 => changed.binding.connector_id = ConnectorId::from_static("fcp.other"),
                1 => changed.binding.zone_id = ZoneId::private(),
                2 => changed.binding.deployment_digest = "cd".repeat(32),
                3 => changed.custody_id = Uuid::from_u128(2),
                4 => changed.source_instance_id = "inst_other".parse().unwrap(),
                5 => changed.state_schema = "fcp.test.cursor.v2".into(),
                _ => unreachable!(),
            }
            assert_eq!(
                changed.validate(),
                Err(ConnectorCheckpointError::CheckpointMismatch)
            );
        }
    }

    #[test]
    fn valid_foreign_checkpoint_cannot_satisfy_selected_custody() {
        for field in 0..5 {
            let mut other = request();
            let expected = match field {
                0 => {
                    other.binding.connector_id = ConnectorId::from_static("fcp.other");
                    ConnectorCheckpointError::BindingMismatch
                }
                1 => {
                    other.binding.zone_id = ZoneId::private();
                    ConnectorCheckpointError::BindingMismatch
                }
                2 => {
                    other.binding.deployment_digest = "cd".repeat(32);
                    ConnectorCheckpointError::BindingMismatch
                }
                3 => {
                    other.custody_id = Uuid::from_u128(2);
                    ConnectorCheckpointError::CustodyMismatch
                }
                4 => {
                    other.source_instance_id = "inst_other".parse().unwrap();
                    ConnectorCheckpointError::InstanceMismatch
                }
                _ => unreachable!(),
            };
            let foreign =
                ConnectorCheckpoint::new(&other, "fcp.test.cursor.v1", json!({})).unwrap();
            assert_eq!(foreign.validate_for(&request()), Err(expected));
        }
    }

    #[test]
    fn invariants_fail_before_state_can_be_restored() {
        for deadline in [0, MAX_CONNECTOR_CHECKPOINT_DEADLINE_MS + 1, u64::MAX] {
            let mut request = request();
            request.deadline_ms = deadline;
            assert_eq!(
                request.validate(),
                Err(ConnectorCheckpointError::InvalidDeadline)
            );
        }
        let mut request = request();
        request.custody_id = Uuid::nil();
        assert_eq!(
            request.validate(),
            Err(ConnectorCheckpointError::InvalidCustody)
        );
        let mut checkpoint = checkpoint();
        checkpoint.version += 1;
        assert_eq!(
            checkpoint.validate(),
            Err(ConnectorCheckpointError::UnsupportedVersion)
        );
        checkpoint.version = CONNECTOR_CHECKPOINT_VERSION;
        checkpoint.quiesced = false;
        assert_eq!(
            checkpoint.validate(),
            Err(ConnectorCheckpointError::NotQuiesced)
        );
        checkpoint.quiesced = true;
        checkpoint.writer_exclusive = false;
        assert_eq!(
            checkpoint.validate(),
            Err(ConnectorCheckpointError::WriterNotExclusive)
        );
        let mut restore = restore_request();
        restore.target_instance_id = restore.checkpoint.source_instance_id.clone();
        assert_eq!(
            restore.validate(),
            Err(ConnectorCheckpointError::SameInstance)
        );
    }

    #[test]
    fn restore_receipt_requires_exact_instance_scope_and_state() {
        let request = restore_request();
        for field in 0..8 {
            let mut receipt = ConnectorRestoreReceipt::new(&request).unwrap();
            let expected = match field {
                0 => {
                    receipt.checkpoint_id = ObjectId::from_bytes([99; 32]);
                    ConnectorCheckpointError::CheckpointMismatch
                }
                1 => {
                    receipt.binding.zone_id = ZoneId::private();
                    ConnectorCheckpointError::BindingMismatch
                }
                2 => {
                    receipt.custody_id = Uuid::from_u128(2);
                    ConnectorCheckpointError::CustodyMismatch
                }
                3 => {
                    receipt.source_instance_id = "inst_other".parse().unwrap();
                    ConnectorCheckpointError::InstanceMismatch
                }
                4 => {
                    receipt.target_instance_id = "inst_other".parse().unwrap();
                    ConnectorCheckpointError::InstanceMismatch
                }
                5 => {
                    receipt.paused = false;
                    ConnectorCheckpointError::NotPaused
                }
                6 => {
                    receipt.writer_exclusive = false;
                    ConnectorCheckpointError::WriterNotExclusive
                }
                7 => {
                    receipt.version += 1;
                    ConnectorCheckpointError::UnsupportedVersion
                }
                _ => unreachable!(),
            };
            assert_eq!(receipt.validate_for(&request), Err(expected));
        }
    }

    #[test]
    fn payload_and_wire_limits_are_enforced_at_the_boundary() {
        let small = checkpoint();
        let empty = ConnectorCheckpoint::new(&request(), "fcp.test.cursor.v1", json!("")).unwrap();
        let overhead = serde_json::to_vec(&empty).unwrap().len();
        let exact = ConnectorCheckpoint::new(
            &request(),
            "fcp.test.cursor.v1",
            json!("a".repeat(MAX_CONNECTOR_CHECKPOINT_BYTES - overhead)),
        )
        .unwrap();
        let bytes = serde_json::to_vec(&exact).unwrap();
        assert_eq!(bytes.len(), MAX_CONNECTOR_CHECKPOINT_BYTES);
        ConnectorCheckpoint::from_slice(&bytes).unwrap();
        let restore = ConnectorRestoreRequest {
            checkpoint: exact,
            target_instance_id: "inst_target".parse().unwrap(),
            deadline_ms: 1,
        };
        ConnectorRestoreRequest::from_slice(&serde_json::to_vec(&restore).unwrap()).unwrap();
        assert_eq!(
            ConnectorCheckpoint::new(
                &request(),
                "fcp.test.cursor.v1",
                json!("a".repeat(MAX_CONNECTOR_CHECKPOINT_BYTES - overhead + 1)),
            ),
            Err(ConnectorCheckpointError::TooLarge {
                max_bytes: MAX_CONNECTOR_CHECKPOINT_BYTES,
            }),
        );
        let mut padded = serde_json::to_vec(&small).unwrap();
        padded.resize(MAX_CONNECTOR_CHECKPOINT_BYTES + 1, b' ');
        assert_eq!(
            ConnectorCheckpoint::from_slice(&padded),
            Err(ConnectorCheckpointError::TooLarge {
                max_bytes: MAX_CONNECTOR_CHECKPOINT_BYTES,
            }),
        );
        assert_eq!(
            ConnectorCheckpointRequest::from_slice(&vec![
                b' ';
                MAX_CONNECTOR_CHECKPOINT_MESSAGE_BYTES + 1
            ],),
            Err(ConnectorCheckpointError::TooLarge {
                max_bytes: MAX_CONNECTOR_CHECKPOINT_MESSAGE_BYTES,
            }),
        );
    }

    #[test]
    fn invalid_unknown_and_ambiguous_fields_are_rejected() {
        let mut request_value = serde_json::to_value(request()).unwrap();
        request_value["path"] = json!("/untrusted/state");
        assert_eq!(
            ConnectorCheckpointRequest::from_value(request_value),
            Err(ConnectorCheckpointError::InvalidEncoding),
        );
        let mut checkpoint_value = serde_json::to_value(checkpoint()).unwrap();
        checkpoint_value["binding"]["unrecognized"] = json!(true);
        assert_eq!(
            ConnectorCheckpoint::from_value(checkpoint_value),
            Err(ConnectorCheckpointError::InvalidEncoding),
        );
        let mut restore_value = serde_json::to_value(restore_request()).unwrap();
        restore_value["activate"] = json!(true);
        assert_eq!(
            ConnectorRestoreRequest::from_value(restore_value),
            Err(ConnectorCheckpointError::InvalidEncoding),
        );
        let mut receipt_value =
            serde_json::to_value(ConnectorRestoreReceipt::new(&restore_request()).unwrap())
                .unwrap();
        receipt_value.as_object_mut().unwrap().remove("paused");
        assert_eq!(
            ConnectorRestoreReceipt::from_value(receipt_value),
            Err(ConnectorCheckpointError::InvalidEncoding),
        );
        assert_eq!(
            ConnectorCheckpointRequest::from_slice(br#"{"deadline_ms":1,"deadline_ms":2}"#,),
            Err(ConnectorCheckpointError::InvalidEncoding),
        );
    }

    #[test]
    fn digest_and_schema_are_bounded_and_canonical() {
        for digest in [
            "a".repeat(63),
            "g".repeat(64),
            "AB".repeat(32),
            "0".repeat(65),
        ] {
            let mut request = request();
            request.binding.deployment_digest = digest;
            assert_eq!(
                request.validate(),
                Err(ConnectorCheckpointError::InvalidDeploymentDigest)
            );
        }
        for schema in [
            "".to_owned(),
            "a".repeat(129),
            "Uppercase".into(),
            "not a schema".into(),
        ] {
            assert_eq!(
                ConnectorCheckpoint::new(&request(), schema, json!({})),
                Err(ConnectorCheckpointError::InvalidStateSchema),
            );
        }
    }

    #[test]
    fn debug_and_errors_do_not_disclose_checkpoint_state() {
        let checkpoint = ConnectorCheckpoint::new(
            &request(),
            "fcp.test.cursor.v1",
            json!({"secret": "do-not-log-this"}),
        )
        .unwrap();
        assert!(!format!("{checkpoint:?}").contains("do-not-log-this"));
        let mut tampered = checkpoint;
        tampered.state["secret"] = json!("changed-secret");
        let error = tampered.validate().unwrap_err();
        assert!(!error.to_string().contains("secret"));
    }
}
