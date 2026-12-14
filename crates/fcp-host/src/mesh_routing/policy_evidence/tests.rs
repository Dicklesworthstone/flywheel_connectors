use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

use base64::Engine as _;
use fcp_core::{POLICY_BUNDLE_SIGNED_FIELDS, PolicyBundlePolicyRef, PolicyBundleSignature};
use fcp_crypto::Ed25519SigningKey;
use serde_json::{Value, json};

use super::*;
use crate::mesh_routing::{MESH_FORWARD_ROUTE, MeshRoutingSettings, unix_now_ms};

fn key(seed: u8) -> Ed25519SigningKey {
    Ed25519SigningKey::from_bytes(&[seed; 32]).unwrap()
}

fn signed(owner: &Ed25519SigningKey, seq: u64) -> PolicyBundle {
    let created = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
    let policies = vec![PolicyBundlePolicyRef {
        object_id: "private-policy".to_owned(),
        schema_id: "fcp://schemas/zone-policy/v1".to_owned(),
        object_hash: format!("blake3-256:{}", "12".repeat(32)),
    }];
    let hash = compute_policy_bundle_hash(
        "private-bundle",
        &ZoneId::work(),
        seq,
        Some(created),
        None,
        &policies,
    )
    .unwrap();
    let mut bundle = PolicyBundle::builder("private-bundle", ZoneId::work(), seq)
        .created_at(created)
        .policies(policies)
        .bundle_hash(hash)
        .signature(PolicyBundleSignature::new(
            "pinned-owner",
            "pending",
            POLICY_BUNDLE_SIGNED_FIELDS
                .iter()
                .map(|field| field.to_string())
                .collect(),
        ))
        .build()
        .unwrap();
    bundle.signature.signature =
        STANDARD.encode(owner.sign(&bundle.signing_bytes().unwrap()).to_bytes());
    bundle
}

fn state(bundle: &PolicyBundle) -> Value {
    json!({
        "format":"fcp-policy-bundle-state",
        "schema_version":"1.0.0",
        "zone_id":"z:work",
        "current":{"bundle":bundle, "applied_at":"2024-01-01T00:00:00Z"},
        "previous":{"bundle":signed(&key(1), 0), "applied_at":"2023-12-01T00:00:00Z"},
        "audit_events":[]
    })
}

fn config(path: &Path, peers: &[&str]) -> Value {
    json!({"zones":[{
        "zone_id":"z:work",
        "owner_key_id":"pinned-owner",
        "owner_public_key_hex":hex::encode(key(1).verifying_key().to_bytes()),
        "state_file":path,
        "peers":peers,
    }]})
}

fn source(path: &Path, peers: &[&str]) -> PolicyEvidence {
    let settings = path.with_extension("config");
    fs::write(&settings, config(path, peers).to_string()).unwrap();
    PolicyEvidence::from_file(&settings).unwrap()
}

#[test]
fn duplicate_authorities_invalid_keys_and_unbounded_sources_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("settings");
    let valid = config(&dir.path().join("state"), &["a", "b"]);
    let mut repeated = valid.clone();
    repeated["zones"]
        .as_array_mut()
        .unwrap()
        .push(valid["zones"][0].clone());
    let mut cases = vec![repeated];
    for (field, value) in [
        ("owner_public_key_hex", json!("00".repeat(32))),
        ("state_file", json!("relative-path")),
        ("peers", json!(["a", "a"])),
        ("peers", json!([""])),
        ("peers", json!([])),
        (
            "peers",
            json!((0..33).map(|i| format!("node-{i}")).collect::<Vec<_>>()),
        ),
    ] {
        let mut changed = valid.clone();
        changed["zones"][0][field] = value;
        cases.push(changed);
    }
    for case in cases {
        fs::write(&file, case.to_string()).unwrap();
        assert!(PolicyEvidence::from_file(&file).is_err(), "{case}");
    }
    fs::write(&file, vec![b' '; MAX_CONFIG + 1]).unwrap();
    assert!(PolicyEvidence::from_file(&file).is_err());
}

#[test]
fn owner_verification_checks_current_state_only_and_recomputes_hash() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    let policy = source(&path, &["a"]);
    let authority = policy.zones.get(&ZoneId::work()).unwrap();
    let read = |document: Value| {
        fs::write(&path, document.to_string()).unwrap();
        authority.read_current()
    };
    let mut bundle = signed(&key(1), 1);
    let initial = read(state(&bundle)).unwrap();
    bundle.signature.signature = key(1).sign(&bundle.signing_bytes().unwrap()).to_hex();
    assert!(read(state(&bundle)).unwrap() == initial);
    assert!(read(state(&signed(&key(2), 1))).is_none());
    let mut wrong_zone = state(&bundle);
    wrong_zone["zone_id"] = json!("z:private");
    assert!(read(wrong_zone).is_none());
    let mut future = state(&bundle);
    future["current"]["applied_at"] = json!("2999-01-01T00:00:00Z");
    assert!(read(future).is_none());
    let mut replaced = bundle.clone();
    replaced.signature.key_id = "other-owner".to_owned();
    assert!(read(state(&replaced)).is_none());
    bundle.policy_seq += 1;
    assert!(read(state(&bundle)).is_none());
    // Even a valid signature over a stale hash must not be accepted.
    bundle.signature.signature = key(1).sign(&bundle.signing_bytes().unwrap()).to_hex();
    assert!(read(state(&bundle)).is_none());
    fs::write(&path, vec![b' '; MAX_STATE + 1]).unwrap();
    assert!(authority.read_current().is_none());
}

fn router(
    node: &str,
    seed: u8,
    path: &Path,
    peers: &[(&str, u8, u16)],
    acl: &[&str],
) -> MeshRouter {
    let peers = peers
        .iter()
        .map(|(id, key_seed, port)| {
            json!({
                "node_id":id,
                "public_key_hex":hex::encode(key(*key_seed).verifying_key().to_bytes()),
                "endpoint":format!("http://127.0.0.1:{port}"),
            })
        })
        .collect::<Vec<_>>();
    let mut router = MeshRouter::new(MeshRoutingSettings {
        node_id: TailscaleNodeId::new(node),
        signing_key: key(seed),
        peers_json: json!(peers).to_string(),
        forward_timeout: Duration::from_secs(3),
    })
    .unwrap();
    router.policy_evidence = Some(Arc::new(source(path, acl)));
    router
}

#[fcp_async_core::runtime::test]
async fn challenge_binds_both_members_nonce_and_the_exact_authorized_request() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    fs::write(&path, state(&signed(&key(1), 1)).to_string()).unwrap();
    let target = router("b", 3, &path, &[("a", 2, 8001), ("c", 4, 8002)], &["a"]);
    let wire = json!({"zone_id":"z:work","version":1}).to_string();
    let sign = |node: &str, seed| {
        MeshForwardEnvelope::sign(
            &key(seed),
            TailscaleNodeId::new(node),
            target.local_node().clone(),
            unix_now_ms(),
            MeshForwardBody::PolicyBundleStatus {
                request_json: wire.clone(),
            },
        )
        .unwrap()
    };
    let stranger = sign("c", 4);
    target.accept_inbound(&stranger).unwrap();
    assert!(
        target
            .policy_bundle_status_for_peer(&stranger, &wire)
            .await
            .is_err()
    );
    let request = sign("a", 2);
    target.accept_inbound(&request).unwrap();
    assert!(
        target
            .policy_bundle_status_for_peer(&request, "{}")
            .await
            .is_err()
    );
    let answer = target
        .policy_bundle_status_for_peer(&request, &wire)
        .await
        .unwrap();
    assert!(!answer.contains("private-bundle"));
    assert!(!answer.contains("pinned-owner"));
    assert!(target.accept_inbound(&request).is_err());
    let verified = target.policy_evidence.as_ref().unwrap().zones[&ZoneId::work()]
        .read_current()
        .unwrap();
    let proof: Proof = serde_json::from_str(&answer).unwrap();
    let a = &request.origin_node;
    let b = &request.target_node;
    assert_eq!(
        proof.commitment,
        verified.proof(a, b, &request.nonce).commitment
    );
    assert_ne!(
        proof.commitment,
        verified.proof(b, a, &request.nonce).commitment
    );
    assert_ne!(proof.commitment, verified.proof(a, b, "other").commitment);
    let alias = router(
        "b",
        3,
        &path,
        &[("a", 2, 8001), ("c", 2, 8002)],
        &["a", "c"],
    );
    assert!(
        alias
            .observe_policy_distribution(&ZoneId::work())
            .await
            .is_none()
    );
}

// Use the actual mesh signing, verification, nonce admission and policy lookup.
// The test server only replaces the HTTP router around these operations.
fn serve_once(listener: TcpListener, receiver: MeshRouter) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let started = Instant::now();
        let mut connection = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(started.elapsed() < Duration::from_secs(5));
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("accept failed: {e}"),
            }
        };
        connection.set_nonblocking(false).unwrap();
        connection
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        connection
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(&connection);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains(MESH_FORWARD_ROUTE));
        let mut size = None;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                size = Some(value.trim().parse::<usize>().unwrap());
            }
        }
        let size = size.unwrap();
        assert!(size < 4096);
        let mut raw = vec![0; size];
        reader.read_exact(&mut raw).unwrap();
        let request: MeshForwardEnvelope = serde_json::from_slice(&raw).unwrap();
        receiver.accept_inbound(&request).unwrap();
        let MeshForwardBody::PolicyBundleStatus { request_json } = &request.body else {
            panic!("expected policy query");
        };
        let response = fcp_async_core::runtime::block_on_sync(
            receiver.policy_bundle_status_for_peer(&request, request_json),
        )
        .unwrap();
        let reply = match response {
            Ok(body) => receiver.sign_reply(&request, 200, body),
            Err(_) => receiver.sign_reply(&request, 403, "{}".to_owned()),
        };
        let json = serde_json::to_string(&reply).unwrap();
        write!(connection, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}", json.len()).unwrap();
    })
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn two_signed_peers_can_agree_diverge_or_lose_owner_authority() {
    let dir = tempfile::tempdir().unwrap();
    let path = |node: &str| dir.path().join(node);
    let current = signed(&key(1), 7);
    for node in ["a", "b", "c"] {
        fs::write(path(node), state(&current).to_string()).unwrap();
    }
    let b = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = TcpListener::bind("127.0.0.1:0").unwrap();
    let local = router(
        "a",
        2,
        &path("a"),
        &[
            ("b", 3, b.local_addr().unwrap().port()),
            ("c", 4, c.local_addr().unwrap().port()),
        ],
        &["b", "c"],
    );
    for (bundle, count, nodes, complete) in [
        (current, 2, 3, true),
        (signed(&key(1), 8), 1, 3, true),
        (signed(&key(8), 8), 1, 2, false),
    ] {
        fs::write(path("c"), state(&bundle).to_string()).unwrap();
        let peer = |node: &str, seed| router(node, seed, &path(node), &[("a", 2, 8001)], &["a"]);
        let first = serve_once(b.try_clone().unwrap(), peer("b", 3));
        let second = serve_once(c.try_clone().unwrap(), peer("c", 4));
        let sample = local
            .observe_policy_distribution(&ZoneId::work())
            .await
            .unwrap();
        first.join().unwrap();
        second.join().unwrap();
        assert_eq!(sample.matching_peers, count);
        assert_eq!(sample.node_count, nodes);
        assert_eq!(sample.complete, complete);
        assert!(sample.owner_signature_age_seconds.is_some());
    }
    assert!(
        local
            .observe_policy_distribution(&ZoneId::private())
            .await
            .is_none()
    );
    fs::write(path("a"), state(&signed(&key(9), 7)).to_string()).unwrap();
    assert!(
        local
            .observe_policy_distribution(&ZoneId::work())
            .await
            .is_none()
    );
}
