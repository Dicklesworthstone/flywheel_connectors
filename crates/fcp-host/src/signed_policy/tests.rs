//! Functional activation, admission and crash-recovery coverage.

use super::*;
use fcp_cbor::SchemaId;
use fcp_crypto::Ed25519SigningKey;
use fcp_prelude::{
    BudgetEnforcement, DecisionReceiptPolicy, ObjectHeader, POLICY_BUNDLE_SIGNED_FIELDS,
    PolicyBundlePolicyRef, PolicyBundleSignature, PolicyPattern, Provenance, UsageBudgetLimit,
    UsageBudgetPolicy, UsageMetricKind, ZoneTransportPolicy,
};
use std::os::unix::fs::{PermissionsExt, symlink};

/// Shared realistic fixture for host budget and live-route integration tests.
pub(crate) fn zone_policy(zone: ZoneId) -> ZonePolicyObject {
    ZonePolicyObject {
        header: ObjectHeader {
            schema: SchemaId::new("fcp.core", "ZonePolicy", semver::Version::new(1, 0, 0)),
            zone_id: zone.clone(),
            created_at: u64::try_from(Utc::now().timestamp() - 2).unwrap(),
            provenance: Provenance::new(zone.clone()),
            refs: Vec::new(),
            foreign_refs: Vec::new(),
            ttl_secs: None,
            placement: None,
            encryption_kind: ObjectEncryptionKind::Plain,
        },
        zone_id: zone,
        principal_allow: Vec::new(),
        principal_deny: Vec::new(),
        connector_allow: Vec::new(),
        connector_deny: Vec::new(),
        capability_allow: Vec::new(),
        capability_deny: Vec::new(),
        capability_ceiling: Vec::new(),
        transport_policy: ZoneTransportPolicy::default(),
        decision_receipts: DecisionReceiptPolicy::default(),
        usage_budget: None,
        requires_posture: None,
    }
}

/// Build exactly the signed fixture consumed by the production verifier.
pub(crate) fn signed_activation(
    owner: &Ed25519SigningKey,
    zone: ZoneId,
    seq: u64,
    previous_id: Option<&str>,
    policy: ZonePolicyObject,
) -> SignedPolicyActivation {
    let object_id = format!("policy-{seq}");
    let object_hash = format!(
        "blake3-256:{}",
        blake3::hash(&to_deterministic_cbor(&policy).unwrap()).to_hex()
    );
    let bundle = PolicyBundle {
        format: "fcp-policy-bundle".to_owned(),
        schema_version: "1.0".to_owned(),
        bundle_id: format!("bundle-{seq}"),
        zone_id: zone,
        policy_seq: seq,
        created_at: Some(Utc::now() - chrono::Duration::seconds(1)),
        previous_bundle: previous_id.map(str::to_owned),
        hash_algo: "blake3-256".to_owned(),
        bundle_hash: String::new(),
        policies: vec![PolicyBundlePolicyRef {
            object_id: object_id.clone(),
            schema_id: SIGNED_ZONE_POLICY_SCHEMA.to_owned(),
            object_hash,
        }],
        signature: PolicyBundleSignature::new(
            "test-owner",
            String::new(),
            POLICY_BUNDLE_SIGNED_FIELDS
                .iter()
                .map(|field| (*field).to_owned())
                .collect(),
        ),
    };
    let mut activation = SignedPolicyActivation {
        bundle,
        objects: BTreeMap::from([(object_id, serde_json::to_value(policy).unwrap())]),
    };
    resign(owner, &mut activation);
    activation
}

fn resign(owner: &Ed25519SigningKey, activation: &mut SignedPolicyActivation) {
    let bundle = &mut activation.bundle;
    bundle.bundle_hash = compute_policy_bundle_hash(
        &bundle.bundle_id,
        &bundle.zone_id,
        bundle.policy_seq,
        bundle.created_at,
        bundle.previous_bundle.as_deref(),
        &bundle.policies,
    )
    .unwrap();
    bundle.signature.signature =
        STANDARD.encode(owner.sign(&bundle.signing_bytes().unwrap()).to_bytes());
}

fn owner() -> Ed25519SigningKey {
    Ed25519SigningKey::from_bytes(&[23; 32]).unwrap()
}

fn private_directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn config(directory: &Path, key: &Ed25519SigningKey) -> SignedPolicyConfig {
    SignedPolicyConfig {
        state_dir: directory.to_path_buf(),
        zones: vec![SignedPolicyZoneConfig {
            zone_id: ZoneId::work(),
            owner_key_id: "test-owner".to_owned(),
            owner_public_key_hex: hex::encode(key.verifying_key().to_bytes()),
        }],
    }
}

fn initial(key: &Ed25519SigningKey) -> SignedPolicyActivation {
    signed_activation(key, ZoneId::work(), 1, None, zone_policy(ZoneId::work()))
}

fn write_private(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn staged_successor(store: &SignedPolicyStore, activation: SignedPolicyActivation) -> Snapshot {
    let mut inner = store.inner.lock().unwrap();
    let now_ms = inner.observe_time().unwrap();
    let zone = activation.bundle.zone_id.clone();
    let verified = verify_activation(&activation, &store.authorities[&zone], now_ms).unwrap();
    let mut successor = inner.snapshot.clone();
    successor.revision += 1;
    let entry = successor.zones.get_mut(zone.as_str()).unwrap();
    entry
        .accepted
        .insert(activation.bundle.bundle_id.clone(), verified.fingerprint);
    entry.current = Some(StoredActivation {
        activation,
        revision: successor.revision,
        activated_at: DateTime::from_timestamp_millis(i64::try_from(now_ms).unwrap()).unwrap(),
    });
    successor
}

#[test]
fn configured_uninitialized_zone_denies_without_unsigned_fallback() {
    let directory = private_directory();
    let store = SignedPolicyStore::open(config(directory.path(), &owner())).unwrap();
    assert!(store.manages_zone(&ZoneId::work()));
    assert!(!store.manages_zone(&ZoneId::private()));
    assert!(store.policy(&ZoneId::work()).is_err());
    assert!(store.policies().is_err());
    assert!(store.policy(&ZoneId::private()).unwrap().is_none());
    let status = store.status(&ZoneId::work()).unwrap();
    assert!(!status.initialized);
    assert!(!status.usable);
    assert_eq!(status.revision, 0);
    assert!(store.require_revision(&ZoneId::work(), 0).is_err());
}

#[test]
fn activation_idempotence_revision_and_policy_survive_restart() {
    let directory = private_directory();
    let key = owner();
    let configuration = config(directory.path(), &key);
    let store = SignedPolicyStore::open(configuration.clone()).unwrap();
    let mut policy = zone_policy(ZoneId::work());
    policy.connector_deny.push(PolicyPattern {
        pattern: "unsafe.*".to_owned(),
    });
    let activation = signed_activation(&key, ZoneId::work(), 1, None, policy);
    let result = store.activate(activation.clone()).unwrap();
    assert!(result.changed);
    assert!(result.status.initialized && result.status.usable);
    assert_eq!(result.status.revision, 1);
    assert_eq!(result.status.policy_seq, Some(1));
    let repeated = store.activate(activation.clone()).unwrap();
    assert!(!repeated.changed);
    assert_eq!(repeated.status, result.status);
    store.require_revision(&ZoneId::work(), 1).unwrap();
    assert!(store.require_revision(&ZoneId::work(), 0).is_err());
    drop(store);
    let reopened = SignedPolicyStore::open(configuration).unwrap();
    assert_eq!(reopened.status(&ZoneId::work()).unwrap(), result.status);
    assert_eq!(
        reopened
            .policy(&ZoneId::work())
            .unwrap()
            .unwrap()
            .connector_deny[0]
            .pattern,
        "unsafe.*"
    );
    assert!(!reopened.activate(activation).unwrap().changed);
}

#[test]
fn sequence_predecessor_and_identity_are_monotonic_even_for_rollback() {
    let directory = private_directory();
    let key = owner();
    let store = SignedPolicyStore::open(config(directory.path(), &key)).unwrap();
    let first = initial(&key);
    store.activate(first.clone()).unwrap();
    let mut same_sequence = signed_activation(
        &key,
        ZoneId::work(),
        1,
        Some("bundle-1"),
        zone_policy(ZoneId::work()),
    );
    same_sequence.bundle.bundle_id = "different-id".to_owned();
    resign(&key, &mut same_sequence);
    assert!(store.activate(same_sequence).is_err());
    let wrong_previous = signed_activation(
        &key,
        ZoneId::work(),
        2,
        Some("not-current"),
        zone_policy(ZoneId::work()),
    );
    assert!(store.activate(wrong_previous).is_err());
    let mut reused_id = signed_activation(
        &key,
        ZoneId::work(),
        2,
        Some("bundle-1"),
        zone_policy(ZoneId::work()),
    );
    reused_id.bundle.bundle_id = "bundle-1".to_owned();
    resign(&key, &mut reused_id);
    assert!(store.activate(reused_id).is_err());

    let mut restricted = zone_policy(ZoneId::work());
    restricted.connector_deny.push(PolicyPattern {
        pattern: "*".to_owned(),
    });
    store
        .activate(signed_activation(
            &key,
            ZoneId::work(),
            2,
            Some("bundle-1"),
            restricted,
        ))
        .unwrap();
    assert!(store.activate(first).is_err());
    let rollback = signed_activation(
        &key,
        ZoneId::work(),
        3,
        Some("bundle-2"),
        zone_policy(ZoneId::work()),
    );
    let result = store.activate(rollback).unwrap();
    assert_eq!(result.status.policy_seq, Some(3));
    assert_eq!(result.status.revision, 3);
    assert!(
        store
            .policy(&ZoneId::work())
            .unwrap()
            .unwrap()
            .connector_deny
            .is_empty()
    );
    assert!(store.require_revision(&ZoneId::work(), 2).is_err());
    store.require_revision(&ZoneId::work(), 3).unwrap();
}

#[test]
fn idempotent_acknowledgement_requires_durable_custody_and_latches_missing_state() {
    let directory = private_directory();
    let key = owner();
    let configuration = config(directory.path(), &key);
    let store = SignedPolicyStore::open(configuration.clone()).unwrap();
    let activation = initial(&key);
    store.activate(activation.clone()).unwrap();
    let committed = directory.path().join(STATE_FILE);
    let saved = directory.path().join("saved-state.json");
    std::fs::rename(&committed, &saved).unwrap();
    assert!(store.activate(activation.clone()).is_err());
    assert!(store.policy(&ZoneId::work()).is_err());
    assert!(store.require_revision(&ZoneId::work(), 1).is_err());
    // A transient repair does not silently clear an observed custody failure.
    std::fs::rename(&saved, &committed).unwrap();
    assert!(store.activate(activation.clone()).is_err());
    assert!(store.status(&ZoneId::work()).is_err());
    drop(store);
    let reopened = SignedPolicyStore::open(configuration).unwrap();
    assert!(!reopened.activate(activation).unwrap().changed);
    reopened.require_revision(&ZoneId::work(), 1).unwrap();
}

#[test]
fn identity_history_survives_restart_and_trust_roots_cannot_reset_it() {
    let directory = private_directory();
    let key = owner();
    let configuration = config(directory.path(), &key);
    let store = SignedPolicyStore::open(configuration.clone()).unwrap();
    store.activate(initial(&key)).unwrap();
    store
        .activate(signed_activation(
            &key,
            ZoneId::work(),
            2,
            Some("bundle-1"),
            zone_policy(ZoneId::work()),
        ))
        .unwrap();
    drop(store);
    let mut changed = configuration.clone();
    changed.zones[0].owner_public_key_hex = hex::encode(
        Ed25519SigningKey::from_bytes(&[31; 32])
            .unwrap()
            .verifying_key()
            .to_bytes(),
    );
    assert!(SignedPolicyStore::open(changed).is_err());
    let store = SignedPolicyStore::open(configuration).unwrap();
    let mut reused = signed_activation(
        &key,
        ZoneId::work(),
        3,
        Some("bundle-2"),
        zone_policy(ZoneId::work()),
    );
    reused.bundle.bundle_id = "bundle-1".to_owned();
    resign(&key, &mut reused);
    assert!(store.activate(reused).is_err());
    assert_eq!(store.status(&ZoneId::work()).unwrap().policy_seq, Some(2));
}

#[test]
fn independent_owner_signature_bundle_hash_and_object_hash_are_all_required() {
    let directory = private_directory();
    let key = owner();
    let store = SignedPolicyStore::open(config(directory.path(), &key)).unwrap();
    let other = Ed25519SigningKey::from_bytes(&[99; 32]).unwrap();
    assert!(store.activate(initial(&other)).is_err());
    let mut wrong_label = initial(&key);
    wrong_label.bundle.signature.key_id = "untrusted-owner".to_owned();
    assert!(store.activate(wrong_label).is_err());
    let mut wrong_hash = initial(&key);
    wrong_hash.bundle.bundle_hash = format!("blake3-256:{}", "ab".repeat(32));
    wrong_hash.bundle.signature.signature = STANDARD.encode(
        key.sign(&wrong_hash.bundle.signing_bytes().unwrap())
            .to_bytes(),
    );
    assert!(store.activate(wrong_hash).is_err());
    let mut altered = initial(&key);
    altered.objects.values_mut().next().unwrap()["transport_policy"]["allow_funnel"] =
        Value::Bool(true);
    assert!(store.activate(altered).is_err());
    let mut bad_fields = initial(&key);
    bad_fields.bundle.signature.signed_fields.pop();
    assert!(store.activate(bad_fields).is_err());
    assert!(!store.status(&ZoneId::work()).unwrap().initialized);
    store.activate(initial(&key)).unwrap();
}

#[test]
fn exactly_one_supported_reference_and_plaintext_matching_header_are_required() {
    let directory = private_directory();
    let key = owner();
    let store = SignedPolicyStore::open(config(directory.path(), &key)).unwrap();
    let mut unsupported = initial(&key);
    unsupported.bundle.policies[0].schema_id = "fcp.core:ZonePolicy@1.0".to_owned();
    resign(&key, &mut unsupported);
    assert!(store.activate(unsupported).is_err());
    let mut extra_ref = initial(&key);
    extra_ref
        .bundle
        .policies
        .push(extra_ref.bundle.policies[0].clone());
    resign(&key, &mut extra_ref);
    assert!(store.activate(extra_ref).is_err());
    let mut extra_object = initial(&key);
    extra_object.objects.insert("extra".to_owned(), Value::Null);
    assert!(store.activate(extra_object).is_err());
    let mut missing = initial(&key);
    missing.objects.clear();
    assert!(store.activate(missing).is_err());
    let mut policy = zone_policy(ZoneId::work());
    policy.header.zone_id = ZoneId::private();
    assert!(
        store
            .activate(signed_activation(&key, ZoneId::work(), 1, None, policy))
            .is_err()
    );
    let mut policy = zone_policy(ZoneId::work());
    policy.header.schema.name = "CapabilityPolicy".to_owned();
    assert!(
        store
            .activate(signed_activation(&key, ZoneId::work(), 1, None, policy))
            .is_err()
    );
    let mut policy = zone_policy(ZoneId::work());
    policy.header.encryption_kind = ObjectEncryptionKind::ThresholdHpkeQuorum {
        threshold: 2,
        epoch: 1,
    };
    assert!(
        store
            .activate(signed_activation(&key, ZoneId::work(), 1, None, policy))
            .is_err()
    );
}

#[test]
fn unsupported_nested_constraints_are_rejected_but_omitted_defaults_are_supported() {
    let directory = private_directory();
    let key = owner();
    let store = SignedPolicyStore::open(config(directory.path(), &key)).unwrap();
    for field in [
        "extra_constraint",
        "header",
        "transport_policy",
        "provenance",
        "header/ttl_secs",
    ] {
        let mut activation = initial(&key);
        let value = activation.objects.values_mut().next().unwrap();
        match field {
            "header" => value["header"]["extra_constraint"] = Value::Bool(true),
            "transport_policy" => value["transport_policy"]["extra_constraint"] = Value::Bool(true),
            "provenance" => value["header"]["provenance"]["extra_constraint"] = Value::Bool(true),
            "header/ttl_secs" => value["header/ttl_secs"] = Value::Null,
            _ => value["extra_constraint"] = Value::Null,
        }
        assert!(
            store.activate(activation).is_err(),
            "accepted unknown constraint in {field}"
        );
    }
    let mut activation = initial(&key);
    let value = activation
        .objects
        .values_mut()
        .next()
        .unwrap()
        .as_object_mut()
        .unwrap();
    value.remove("principal_allow");
    value.remove("transport_policy");
    value.insert("usage_budget".to_owned(), Value::Null);
    value.get_mut("header").unwrap()["encryption_kind"] = Value::String("plain".to_owned());
    store.activate(activation).unwrap();
}

#[test]
fn invalid_budgets_and_future_or_expired_policy_cannot_activate() {
    let directory = private_directory();
    let key = owner();
    let store = SignedPolicyStore::open(config(directory.path(), &key)).unwrap();
    let mut policy = zone_policy(ZoneId::work());
    policy.usage_budget = Some(UsageBudgetPolicy {
        enforcement: BudgetEnforcement::Deny,
        budgets: vec![UsageBudgetLimit {
            metric: UsageMetricKind::Tokens,
            limit: 10,
            window_seconds: 0,
        }],
    });
    assert!(
        store
            .activate(signed_activation(&key, ZoneId::work(), 1, None, policy))
            .is_err()
    );
    let mut future = initial(&key);
    future.bundle.created_at = Some(Utc::now() + chrono::Duration::hours(1));
    resign(&key, &mut future);
    assert!(store.activate(future).is_err());
    let mut missing_time = initial(&key);
    missing_time.bundle.created_at = None;
    resign(&key, &mut missing_time);
    assert!(store.activate(missing_time).is_err());
    let mut expired = zone_policy(ZoneId::work());
    expired.header.created_at -= 3_600;
    expired.header.ttl_secs = Some(10);
    assert!(
        store
            .activate(signed_activation(&key, ZoneId::work(), 1, None, expired))
            .is_err()
    );
    let mut future_object = zone_policy(ZoneId::work());
    future_object.header.created_at += 3_600;
    assert!(
        store
            .activate(signed_activation(
                &key,
                ZoneId::work(),
                1,
                None,
                future_object
            ))
            .is_err()
    );
    store.activate(initial(&key)).unwrap();
}

#[test]
fn expiry_remains_inspectable_but_blocks_policy_and_dispatch_fence() {
    let directory = private_directory();
    let key = owner();
    let store = SignedPolicyStore::open(config(directory.path(), &key)).unwrap();
    let mut policy = zone_policy(ZoneId::work());
    policy.header.ttl_secs = Some(60);
    store
        .activate(signed_activation(&key, ZoneId::work(), 1, None, policy))
        .unwrap();
    store.require_revision(&ZoneId::work(), 1).unwrap();
    {
        let mut inner = store.inner.lock().unwrap();
        inner.clock_ms += 120_000;
        inner.clock_at = Instant::now();
    }
    let status = store.status(&ZoneId::work()).unwrap();
    assert!(status.initialized);
    assert!(!status.usable);
    assert_eq!(status.policy_seq, Some(1));
    assert!(store.policy(&ZoneId::work()).is_err());
    assert!(store.policies().is_err());
    assert!(store.require_revision(&ZoneId::work(), 1).is_err());
    // Reading the earlier wall clock cannot resurrect an expired policy.
    assert!(!store.status(&ZoneId::work()).unwrap().usable);
}

#[test]
fn authorization_reads_never_wait_for_the_commit_mutex() {
    let directory = private_directory();
    let key = owner();
    let store = SignedPolicyStore::open(config(directory.path(), &key)).unwrap();
    store.activate(initial(&key)).unwrap();
    let guard = store.inner.lock().unwrap();
    assert!(store.policy(&ZoneId::work()).is_err());
    assert!(store.policies().is_err());
    assert!(store.status(&ZoneId::work()).is_err());
    assert!(store.require_revision(&ZoneId::work(), 1).is_err());
    drop(guard);
    store.require_revision(&ZoneId::work(), 1).unwrap();
}

#[test]
fn unrelated_zone_activation_preserves_the_dispatch_revision() {
    let directory = private_directory();
    let key = owner();
    let mut configuration = config(directory.path(), &key);
    let mut second_zone = configuration.zones[0].clone();
    second_zone.zone_id = ZoneId::private();
    configuration.zones.push(second_zone);
    let store = SignedPolicyStore::open(configuration).unwrap();
    store.activate(initial(&key)).unwrap();
    assert!(store.policies().is_err());
    store
        .activate(signed_activation(
            &key,
            ZoneId::private(),
            1,
            None,
            zone_policy(ZoneId::private()),
        ))
        .unwrap();
    assert_eq!(store.policies().unwrap().len(), 2);
    assert_eq!(store.status(&ZoneId::private()).unwrap().revision, 2);
    store.require_revision(&ZoneId::work(), 1).unwrap();
}

#[test]
fn writer_is_exclusive_and_files_are_private() {
    let directory = private_directory();
    let key = owner();
    let configuration = config(directory.path(), &key);
    let store = SignedPolicyStore::open(configuration.clone()).unwrap();
    assert!(SignedPolicyStore::open(configuration.clone()).is_err());
    store.activate(initial(&key)).unwrap();
    for name in [STATE_FILE, LOCK_FILE] {
        let metadata = std::fs::metadata(directory.path().join(name)).unwrap();
        assert_eq!(metadata.mode() & 0o077, 0);
        assert_eq!(metadata.nlink(), 1);
    }
    drop(store);
    SignedPolicyStore::open(configuration).unwrap();
}

#[test]
fn complete_staged_successor_is_recovered_before_policy_reads() {
    let directory = private_directory();
    let key = owner();
    let configuration = config(directory.path(), &key);
    let store = SignedPolicyStore::open(configuration.clone()).unwrap();
    store.activate(initial(&key)).unwrap();
    let mut policy = zone_policy(ZoneId::work());
    policy.connector_deny.push(PolicyPattern {
        pattern: "*".to_owned(),
    });
    let successor = staged_successor(
        &store,
        signed_activation(&key, ZoneId::work(), 2, Some("bundle-1"), policy),
    );
    write_private(
        &directory.path().join(STAGE_FILE),
        &encode_snapshot(&successor).unwrap(),
    );
    drop(store);
    let recovered = SignedPolicyStore::open(configuration).unwrap();
    assert_eq!(
        recovered.status(&ZoneId::work()).unwrap().policy_seq,
        Some(2)
    );
    assert_eq!(
        recovered
            .policy(&ZoneId::work())
            .unwrap()
            .unwrap()
            .connector_deny[0]
            .pattern,
        "*"
    );
    assert!(!directory.path().join(STAGE_FILE).exists());
    assert!(recovered.require_revision(&ZoneId::work(), 1).is_err());
    recovered.require_revision(&ZoneId::work(), 2).unwrap();
}

#[test]
fn torn_stage_latches_runtime_failure_and_restart_cannot_use_old_policy() {
    let directory = private_directory();
    let key = owner();
    let configuration = config(directory.path(), &key);
    let store = SignedPolicyStore::open(configuration.clone()).unwrap();
    store.activate(initial(&key)).unwrap();
    write_private(&directory.path().join(STAGE_FILE), b"{\"incomplete\":");
    let next = signed_activation(
        &key,
        ZoneId::work(),
        2,
        Some("bundle-1"),
        zone_policy(ZoneId::work()),
    );
    assert!(store.activate(next).is_err());
    assert!(store.policy(&ZoneId::work()).is_err());
    assert!(store.status(&ZoneId::work()).is_err());
    assert!(store.require_revision(&ZoneId::work(), 1).is_err());
    drop(store);
    assert!(SignedPolicyStore::open(configuration).is_err());
    assert_eq!(
        std::fs::read(directory.path().join(STAGE_FILE)).unwrap(),
        b"{\"incomplete\":"
    );
}

#[test]
fn missing_initialized_snapshot_cannot_be_recreated_or_recovered_from_stage() {
    let directory = private_directory();
    let key = owner();
    let configuration = config(directory.path(), &key);
    let store = SignedPolicyStore::open(configuration.clone()).unwrap();
    store.activate(initial(&key)).unwrap();
    let next = signed_activation(
        &key,
        ZoneId::work(),
        2,
        Some("bundle-1"),
        zone_policy(ZoneId::work()),
    );
    let successor = staged_successor(&store, next);
    write_private(
        &directory.path().join(STAGE_FILE),
        &encode_snapshot(&successor).unwrap(),
    );
    drop(store);
    std::fs::rename(
        directory.path().join(STATE_FILE),
        directory.path().join("saved-state.json"),
    )
    .unwrap();
    assert!(SignedPolicyStore::open(configuration).is_err());
    assert!(!directory.path().join(STATE_FILE).exists());
    assert!(directory.path().join(STAGE_FILE).exists());
}

#[test]
fn validly_checksummed_stage_cannot_skip_accepted_history() {
    let directory = private_directory();
    let key = owner();
    let configuration = config(directory.path(), &key);
    let store = SignedPolicyStore::open(configuration.clone()).unwrap();
    store.activate(initial(&key)).unwrap();
    let next = signed_activation(
        &key,
        ZoneId::work(),
        2,
        Some("wrong-predecessor"),
        zone_policy(ZoneId::work()),
    );
    let successor = staged_successor(&store, next);
    write_private(
        &directory.path().join(STAGE_FILE),
        &encode_snapshot(&successor).unwrap(),
    );
    drop(store);
    assert!(SignedPolicyStore::open(configuration).is_err());
}

#[test]
fn corrupted_snapshot_never_resets_monotonic_history() {
    let directory = private_directory();
    let key = owner();
    let configuration = config(directory.path(), &key);
    let store = SignedPolicyStore::open(configuration.clone()).unwrap();
    store.activate(initial(&key)).unwrap();
    drop(store);
    let path = directory.path().join(STATE_FILE);
    let mut value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    value["snapshot"]["revision"] = Value::from(0);
    std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(SignedPolicyStore::open(configuration).is_err());
}

#[test]
fn symlink_hardlink_and_shared_directory_state_are_refused() {
    let root = private_directory();
    let key = owner();
    let actual = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(root.path())
        .unwrap();
    let alias = root.path().join("alias");
    symlink(actual.path(), &alias).unwrap();
    assert!(SignedPolicyStore::open(config(&alias, &key)).is_err());
    std::fs::set_permissions(actual.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(SignedPolicyStore::open(config(actual.path(), &key)).is_err());
    std::fs::set_permissions(actual.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let configuration = config(actual.path(), &key);
    let store = SignedPolicyStore::open(configuration.clone()).unwrap();
    drop(store);
    std::fs::hard_link(
        actual.path().join(STATE_FILE),
        root.path().join("state-alias"),
    )
    .unwrap();
    assert!(SignedPolicyStore::open(configuration).is_err());
}

#[test]
fn oversized_activation_is_rejected_without_latching_a_healthy_store() {
    let directory = private_directory();
    let key = owner();
    let store = SignedPolicyStore::open(config(directory.path(), &key)).unwrap();
    let mut oversized = initial(&key);
    oversized.objects.values_mut().next().unwrap()["extra"] =
        Value::String("x".repeat(MAX_SIGNED_POLICY_BYTES));
    assert!(store.activate(oversized).is_err());
    assert!(!store.status(&ZoneId::work()).unwrap().initialized);
    store.activate(initial(&key)).unwrap();
}
