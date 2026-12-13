//! Real mesh transport, admin admission and durable replica recovery regressions.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use fcp_cbor::{CanonicalSerializer, SchemaId};
use fcp_crypto::Ed25519SigningKey;
use fcp_evidence::{ObjectHeader, RetentionClass, StorageMeta};
use fcp_host::mesh_routing::{MESH_FORWARD_ROUTE, MeshRoutingSettings};
use fcp_host::{
    CONNECTOR_STATE_RECOVERY_SCHEMA_VERSION, ConnectorStateRecoveryOutcome,
    ConnectorStateTransferLimits,
};
use fcp_kernel::{ConnectorStateObject, ConnectorStateRoot};
use fcp_mesh::invoke_route::MeshForwardEnvelope;
use fcp_prelude::Signature;

use super::*;

const CONNECTOR: &str = "fcp.test.state-transfer:utility:1.0.0";
const GRANT: &str = "restore-exact-connector-state";
const PULL_ROUTE: &str = "/rpc/admin/connectors/{connector_id}/state/pull";
const STORE_QUOTA: u64 = 2 * 1024 * 1024;

fn signing_key(seed: u8) -> Ed25519SigningKey {
    Ed25519SigningKey::from_bytes(&[seed; 32]).expect("fixture signing key")
}

fn writer_pin() -> [u8; 32] {
    signing_key(0x51).verifying_key().to_bytes()
}

fn object_key() -> ObjectIdKey {
    ObjectIdKey::from_bytes([0x42; 32])
}

fn transfer_scope() -> ConnectorStateTransferScope {
    ConnectorStateTransferScope {
        connector_id: ConnectorId::from_static(CONNECTOR),
        zone_id: ZoneId::work(),
        instance_id: None,
    }
}

fn transfer_limits() -> ConnectorStateTransferLimits {
    ConnectorStateTransferLimits {
        max_objects: 16,
        max_canonical_bytes: 64 * 1024,
        max_wire_bytes: 128 * 1024,
    }
}

fn private_bind() -> BindTarget {
    BindTarget::Tcp("127.0.0.1:0".parse().expect("loopback bind"))
}

fn grant(
    direction: ConnectorStateTransferDirection,
    peer: &str,
    root: ObjectId,
) -> ConnectorStateTransferGrant {
    ConnectorStateTransferGrant {
        grant_id: GRANT.to_owned(),
        direction,
        peer_node: peer.to_owned(),
        scope: transfer_scope(),
        root_object_id: root,
        expires_at: Utc::now() + chrono::Duration::hours(1),
        limits: transfer_limits(),
    }
}

fn follow_grant(
    direction: ConnectorStateTransferDirection,
    peer: &str,
) -> ConnectorStateFollowGrant {
    ConnectorStateFollowGrant {
        grant_id: GRANT.to_owned(),
        direction,
        peer_node: peer.to_owned(),
        scope: transfer_scope(),
        expires_at: Utc::now() + chrono::Duration::hours(1),
        limits: transfer_limits(),
    }
}

fn sync_request() -> ConnectorStateSyncRequest {
    ConnectorStateSyncRequest {
        peer_node: "donor".to_owned(),
        request: fcp_host::ConnectorStateDiscoveryRequest {
            grant_id: GRANT.to_owned(),
            scope: transfer_scope(),
            limits: transfer_limits(),
        },
    }
}

fn store_config(
    source: Option<PathBuf>,
    retain_replica: bool,
    writer: [u8; 32],
) -> TransferStoreConfig {
    TransferStoreConfig {
        scope: transfer_scope(),
        object_id_key_hex: hex::encode(object_key().as_bytes()),
        trusted_writer_keys_hex: vec![hex::encode(writer)],
        source_objects_dir: source,
        source_mac_key_hex: None,
        source_max_recovery_bytes: None,
        retain_replica,
        replica_max_recovery_bytes: None,
        max_store_bytes: STORE_QUOTA,
    }
}

fn recipient_config(root_dir: &StdPath, root: ObjectId, writer: [u8; 32]) -> TransferConfig {
    TransferConfig {
        replica_root: Some(root_dir.to_path_buf()),
        stores: vec![store_config(None, true, writer)],
        grants: vec![grant(
            ConnectorStateTransferDirection::Import,
            "donor",
            root,
        )],
        follow_grants: vec![],
    }
}

fn header(schema: SchemaId, refs: Vec<ObjectId>, created_at: u64) -> ObjectHeader {
    ObjectHeader {
        encryption_kind: Default::default(),
        schema,
        zone_id: transfer_scope().zone_id,
        created_at,
        provenance: Provenance::new(transfer_scope().zone_id),
        refs,
        foreign_refs: Vec::new(),
        ttl_secs: None,
        placement: None,
    }
}

fn stored(header: &ObjectHeader, value: &impl Serialize) -> StoredObject {
    let body = CanonicalSerializer::serialize(value, &header.schema).expect("canonical fixture");
    StoredObject {
        object_id: StoredObject::derive_id(header, &body, &object_key()).expect("keyed object ID"),
        header: header.clone(),
        body,
        storage: StorageMeta {
            retention: RetentionClass::Pinned,
        },
    }
}

fn source_fixture_objects() -> (ObjectId, Vec<ObjectId>, Vec<StoredObject>) {
    let mut objects = Vec::new();
    let writer = signing_key(0x51);
    let lease_id = ObjectId::from_bytes([0x17; 32]);
    let mut ancestry = Vec::new();
    for seq in 0..2_u8 {
        let prev = ancestry.last().copied();
        let mut refs = vec![lease_id];
        refs.extend(prev);
        let mut state = ConnectorStateObject {
            header: header(
                FcpStoreConnectorStateStore::state_object_schema_id(),
                refs,
                1_800_200_000 + u64::from(seq),
            ),
            connector_id: transfer_scope().connector_id,
            instance_id: None,
            zone_id: transfer_scope().zone_id,
            prev,
            seq: u64::from(seq),
            state_cbor: vec![0xa1, 0x61, b'n', seq],
            updated_at: 1_800_200_000 + u64::from(seq),
            lease_seq: 17,
            lease_object_id: lease_id,
            writer_public_key: [0; 32],
            signature: Signature::zero(),
        };
        state.sign_with(&writer).expect("signed canonical state");
        let object = stored(&state.header, &state);
        ancestry.push(object.object_id);
        objects.push(object);
    }
    let head = *ancestry.last().expect("source head");
    let root = ConnectorStateRoot {
        header: header(
            FcpStoreConnectorStateStore::root_schema_id(),
            vec![head],
            1_800_200_002,
        ),
        connector_id: transfer_scope().connector_id,
        instance_id: None,
        zone_id: transfer_scope().zone_id,
        model: ConnectorStateModel::SingletonWriter,
        head: Some(head),
        state_schema_version: 1,
    };
    let root = stored(&root.header, &root);
    let root_id = root.object_id;
    objects.push(root);
    (root_id, ancestry, objects)
}

async fn seed_source(objects: &DurableObjectStore) -> (ObjectId, Vec<ObjectId>) {
    let (root, ancestry, source) = source_fixture_objects();
    for object in source {
        objects
            .put(object)
            .await
            .expect("persist source state and root");
    }
    (root, ancestry)
}

fn directory_bytes(path: &StdPath) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(path)
        .expect("fixture store directory")
        .map(|entry| {
            let entry = entry.expect("store directory entry");
            assert!(entry.file_type().expect("store file type").is_file());
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).expect("store file bytes"),
            )
        })
        .collect()
}

fn pull_app(state: Arc<AppState>) -> Router {
    Router::new()
        .route(cutover_placement::ROUTE, get(cutover_placement::handler))
        .route(
            PULL_ROUTE,
            post(pull_handler).layer(axum::extract::DefaultBodyLimit::max(PULL_REQUEST_MAX_BYTES)),
        )
        .route_layer(from_fn_with_state(
            Arc::clone(&state),
            admin_auth_middleware,
        ))
        .with_state(state)
}

async fn read_replication_gate(fixture: &LiveTransfer, query: &str, expected: StatusCode) -> Value {
    let before = directory_bytes(&fixture.replica_dir());
    let request = Request::builder()
        .method("GET")
        .uri(format!("{}?{query}", cutover_placement::ROUTE))
        .header(axum::http::header::AUTHORIZATION, "Bearer topsecret")
        .header(ADMIN_ZONE_HEADER, "z:owner")
        .body(Body::empty())
        .unwrap();
    let response = pull_app(Arc::clone(&fixture.recipient))
        .oneshot(request)
        .await
        .unwrap();
    assert_eq!(response.status(), expected);
    assert_eq!(before, directory_bytes(&fixture.replica_dir()));
    if expected != StatusCode::OK {
        return Value::Null;
    }
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let payload: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(!payload.to_string().contains(GRANT));
    assert!(
        !payload
            .to_string()
            .contains(&fixture.request.request.root_object_id.to_string())
    );
    payload["gates"][1].clone()
}

async fn request_pull(
    state: Arc<AppState>,
    request: &impl Serialize,
    authorization: Option<&str>,
    zone: Option<&str>,
) -> Response {
    let mut builder = Request::builder()
        .method("POST")
        .uri(format!("/rpc/admin/connectors/{CONNECTOR}/state/pull"))
        .header(axum::http::header::CONTENT_TYPE, "application/json");
    if let Some(authorization) = authorization {
        builder = builder.header(axum::http::header::AUTHORIZATION, authorization);
    }
    if let Some(zone) = zone {
        builder = builder.header(ADMIN_ZONE_HEADER, zone);
    }
    pull_app(state)
        .oneshot(
            builder
                .body(Body::from(serde_json::to_vec(request).expect("pull JSON")))
                .expect("admin request"),
        )
        .await
        .expect("infallible admin router")
}

async fn successful_pull(
    state: Arc<AppState>,
    request: &ConnectorStatePullRequest,
) -> ConnectorStatePullResponse {
    let response = request_pull(state, request, Some("Bearer topsecret"), Some("z:owner")).await;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("bounded admin response");
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).expect("typed replica result")
}

struct LiveTransfer {
    // Keep the real canonical writer alive while the donor observes it.
    source: Arc<DurableObjectStore>,
    source_dir: PathBuf,
    replica_root: PathBuf,
    recipient: Arc<AppState>,
    recipient_writer: [u8; 32],
    request: ConnectorStatePullRequest,
    ancestry: Vec<ObjectId>,
    donor_endpoint: String,
    mesh_requests: Arc<AtomicU64>,
    shutdown: fcp_async_core::channel::watch::Sender<bool>,
    server: JoinHandle<HostResult<()>>,
    _directory: tempfile::TempDir,
}

impl LiveTransfer {
    async fn start(recipient_writer: [u8; 32]) -> Self {
        Self::start_with_pending_source(recipient_writer, false).await
    }

    async fn start_with_pending_source(recipient_writer: [u8; 32], pending: bool) -> Self {
        Self::start_with_authority(recipient_writer, pending, false).await
    }

    async fn start_with_authority(recipient_writer: [u8; 32], pending: bool, follow: bool) -> Self {
        let directory = tempfile::tempdir().expect("durable transfer fixture");
        let source_dir = directory.path().join("canonical-objects");
        let replica_root = directory.path().join("host-state");
        let source = Arc::new(
            DurableObjectStore::open(DurableObjectStoreConfig::new(&source_dir))
                .expect("canonical writer"),
        );
        let (root, ancestry, source_objects) = source_fixture_objects();
        // A real existing WAL is visible at startup. The pending-source case
        // leaves the second state and root unpublished until the test writes
        // them while both hosts are already running.
        for object in source_objects.into_iter().take(if pending { 1 } else { 3 }) {
            source.put(object).await.expect("persist initial source");
        }
        let donor_service = open_service(
            TransferConfig {
                replica_root: None,
                stores: vec![store_config(Some(source_dir.clone()), false, writer_pin())],
                grants: if follow {
                    vec![]
                } else {
                    vec![grant(
                        ConnectorStateTransferDirection::Export,
                        "recipient",
                        root,
                    )]
                },
                follow_grants: if follow {
                    vec![follow_grant(
                        ConnectorStateTransferDirection::Export,
                        "recipient",
                    )]
                } else {
                    vec![]
                },
            },
            &private_bind(),
        )
        .expect("read-only donor alongside canonical writer");
        let mut recipient_config = recipient_config(&replica_root, root, recipient_writer);
        if follow {
            recipient_config.grants.clear();
            recipient_config.follow_grants = vec![follow_grant(
                ConnectorStateTransferDirection::Import,
                "donor",
            )];
        }
        let recipient_service =
            open_service(recipient_config, &private_bind()).expect("exclusive retained replica");

        let (donor_endpoint, mesh_requests, shutdown, server) =
            Self::serve_donor(donor_service, "donor", 0xd1).await;
        let recipient = Arc::new(AppState {
            connector_state_replication: Some(Arc::new(recipient_service)),
            mesh: Some(Self::recipient_router("recipient", 0xc1, &donor_endpoint)),
            ..(*crate::tests::cancel_route_test_state()).clone()
        });
        Self {
            source,
            source_dir,
            replica_root,
            recipient,
            recipient_writer,
            request: ConnectorStatePullRequest {
                peer_node: "donor".to_owned(),
                request: ConnectorStateExportRequest {
                    grant_id: GRANT.to_owned(),
                    scope: transfer_scope(),
                    root_object_id: root,
                    limits: transfer_limits(),
                },
            },
            ancestry,
            donor_endpoint,
            mesh_requests,
            shutdown,
            server,
            _directory: directory,
        }
    }

    async fn serve_donor(
        donor_service: ConnectorStateReplicationService,
        node: &str,
        seed: u8,
    ) -> (
        String,
        Arc<AtomicU64>,
        fcp_async_core::channel::watch::Sender<bool>,
        JoinHandle<HostResult<()>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("donor listener");
        let donor_endpoint = format!("http://{}", listener.local_addr().expect("donor address"));
        let donor = Arc::new(AppState {
            connector_state_replication: Some(Arc::new(donor_service)),
            mesh: Some(Arc::new(
                MeshRouter::new(MeshRoutingSettings {
                    node_id: TailscaleNodeId::new(node),
                    signing_key: signing_key(seed),
                    peers_json: json!([
                        {
                            "node_id": "recipient",
                            "endpoint": "http://127.0.0.1:1",
                            "public_key_hex": hex::encode(signing_key(0xc1).verifying_key().to_bytes()),
                        },
                        {
                            // Mesh membership alone does not grant disclosure.
                            "node_id": "ungranted-recipient",
                            "endpoint": "http://127.0.0.1:2",
                            "public_key_hex": hex::encode(signing_key(0xc2).verifying_key().to_bytes()),
                        }
                    ])
                    .to_string(),
                    forward_timeout: Duration::from_secs(5),
                })
                .expect("authenticating donor router"),
            )),
            ..(*crate::tests::cancel_route_test_state()).clone()
        });
        let mesh_requests = Arc::new(AtomicU64::new(0));
        let observed_requests = Arc::clone(&mesh_requests);
        let app = Router::new()
            .route(
                MESH_FORWARD_ROUTE,
                post(
                    move |state: State<Arc<AppState>>, envelope: Json<MeshForwardEnvelope>| {
                        observed_requests.fetch_add(1, Ordering::SeqCst);
                        // Exercise production signature/nonce admission and export
                        // dispatch. This fixture never fabricates a signed reply.
                        mesh_forward_handler(state, envelope)
                    },
                ),
            )
            .with_state(donor);
        let (shutdown, shutdown_rx) = fcp_async_core::channel::watch::channel(false);
        let server = task::spawn(async move { serve_tcp(listener, app, shutdown_rx).await });
        (donor_endpoint, mesh_requests, shutdown, server)
    }

    fn recipient_router(node: &str, key: u8, endpoint: &str) -> Arc<MeshRouter> {
        Arc::new(
            MeshRouter::new(MeshRoutingSettings {
                node_id: TailscaleNodeId::new(node),
                signing_key: signing_key(key),
                peers_json: json!([{
                    "node_id": "donor",
                    "endpoint": endpoint,
                    "public_key_hex": hex::encode(signing_key(0xd1).verifying_key().to_bytes()),
                }])
                .to_string(),
                forward_timeout: Duration::from_secs(5),
            })
            .expect("recipient mesh router"),
        )
    }

    fn recovery_plan(&mut self, alternate_endpoint: &str) -> ConnectorStateRecoveryRequest {
        let mut alternate = self.request.clone();
        alternate.peer_node = "alternate".to_owned();
        alternate.request.grant_id = "restore-alternate".to_owned();
        let state = Arc::get_mut(&mut self.recipient).expect("unshared fixture recipient");
        let service = Arc::get_mut(
            state
                .connector_state_replication
                .as_mut()
                .expect("replica service"),
        )
        .expect("unshared fixture service");
        let mut alternate_grant = grant(
            ConnectorStateTransferDirection::Import,
            "alternate",
            self.request.request.root_object_id,
        );
        alternate_grant
            .grant_id
            .clone_from(&alternate.request.grant_id);
        service
            .add_grant(alternate_grant)
            .expect("independent alternate import grant");
        state.mesh = Some(Arc::new(
            MeshRouter::new(MeshRoutingSettings {
                node_id: TailscaleNodeId::new("recipient"),
                signing_key: signing_key(0xc1),
                peers_json: json!([
                    {
                        "node_id": "donor",
                        "endpoint": self.donor_endpoint,
                        "public_key_hex": hex::encode(signing_key(0xd1).verifying_key().to_bytes()),
                    },
                    {
                        "node_id": "alternate",
                        "endpoint": alternate_endpoint,
                        "public_key_hex": hex::encode(signing_key(0xd1).verifying_key().to_bytes()),
                    }
                ])
                .to_string(),
                forward_timeout: Duration::from_secs(5),
            })
            .expect("recovery recipient router"),
        ));
        ConnectorStateRecoveryRequest {
            candidates: vec![self.request.clone(), alternate],
            attempt_timeout_ms: 2_000,
            total_timeout_ms: 10_000,
        }
    }

    fn replica_dir(&self) -> PathBuf {
        replica_objects_dir(&self.replica_root, &transfer_scope()).expect("replica namespace")
    }

    fn replica_reader(&self) -> Arc<FcpStoreConnectorStateStore> {
        let mut config = DurableObjectStoreConfig::new(self.replica_dir());
        config.max_bytes = STORE_QUOTA;
        config.mac_key = Some(blake3::derive_key(
            "fcp.host.connector-state-replica.wal.v1",
            object_key().as_bytes(),
        ));
        adapter(
            Arc::new(DurableObjectStore::open_read_only(config).expect("durable replica observer")),
            object_key(),
            &transfer_scope(),
            &[self.recipient_writer],
        )
    }

    async fn assert_ancestry(&self) {
        let reader = self.replica_reader();
        let (id, root) = reader
            .read_root()
            .await
            .expect("authenticated root")
            .expect("retained root");
        assert_eq!(id, self.request.request.root_object_id);
        assert_eq!(root.head, self.ancestry.last().copied());
        let chain = reader
            .read_chain(None, 8)
            .await
            .expect("authenticated complete ancestry");
        assert_eq!(
            chain.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            self.ancestry
        );
        assert_eq!(
            chain.iter().map(|(_, state)| state.seq).collect::<Vec<_>>(),
            vec![0, 1]
        );
        assert_eq!(chain[1].1.prev, Some(chain[0].0));
        for (_, state) in chain {
            assert_eq!(state.writer_public_key, writer_pin());
            state
                .verify_signature_with(&signing_key(0x51).verifying_key())
                .expect("persisted writer signature");
        }
    }

    fn restart_recipient(&mut self) {
        self.restart_recipient_with_authority(false);
    }

    fn restart_recipient_with_authority(&mut self, follow: bool) {
        // The admin router is per request, so replacing this sole state drops
        // every replica writer before opening the persistent namespace again.
        self.recipient = Arc::new(AppState {
            mesh: self.recipient.mesh.clone(),
            ..(*crate::tests::cancel_route_test_state()).clone()
        });
        let mut config = recipient_config(
            &self.replica_root,
            self.request.request.root_object_id,
            self.recipient_writer,
        );
        if follow {
            config.grants.clear();
            config.follow_grants = vec![follow_grant(
                ConnectorStateTransferDirection::Import,
                "donor",
            )];
        }
        let service = open_service(config, &private_bind())
            .expect("recover retained replica after service restart");
        Arc::get_mut(&mut self.recipient)
            .expect("sole recipient state")
            .connector_state_replication = Some(Arc::new(service));
    }

    async fn stop(self) {
        self.shutdown.send(true).expect("stop donor listener");
        self.server
            .await
            .expect("donor task")
            .expect("donor shutdown");
    }
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn follow_sync_discovers_and_advances_a_real_durable_replica_without_restarting() {
    const QUERY: &str = "live_replication=true&zone=z:work&min_connectors=1&replica_count=2";
    let fixture = LiveTransfer::start_with_authority(writer_pin(), false, true).await;
    let request = sync_request();
    let body = json!({"sync": &request});
    let initial_source = directory_bytes(&fixture.source_dir);
    let empty_replica = directory_bytes(&fixture.replica_dir());
    for (authorization, zone) in [
        (None, None),
        (Some("Bearer wrong-token"), Some("z:owner")),
        (Some("Bearer topsecret"), Some("z:work")),
    ] {
        let response =
            request_pull(Arc::clone(&fixture.recipient), &body, authorization, zone).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(fixture.mesh_requests.load(Ordering::SeqCst), 0);
    assert_eq!(directory_bytes(&fixture.replica_dir()), empty_replica);
    let first = request_pull(
        Arc::clone(&fixture.recipient),
        &body,
        Some("Bearer topsecret"),
        Some("z:owner"),
    )
    .await;
    assert_eq!(first.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(first.into_body(), 16 * 1024)
        .await
        .unwrap();
    let first: ConnectorStatePullResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(first.root_object_id, fixture.request.request.root_object_id);
    assert!(first.replica_only && first.replica_root_published);
    assert_eq!(first.object_count, 3);
    assert_eq!(directory_bytes(&fixture.source_dir), initial_source);
    fixture.assert_ancestry().await;

    for invalid in [
        "live_replication=true",
        &format!("{QUERY}&state_staleness_seconds=0"),
    ] {
        read_replication_gate(&fixture, invalid, StatusCode::BAD_REQUEST).await;
    }
    for query in ["zone=z:work", "live_replication=true&zone=z:private"] {
        let gate = read_replication_gate(&fixture, query, StatusCode::OK).await;
        assert_eq!(gate["status"], "skip");
    }
    assert_eq!(fixture.mesh_requests.load(Ordering::SeqCst), 2);
    let baseline = read_replication_gate(&fixture, QUERY, StatusCode::OK).await;
    assert_eq!(baseline["status"], "skip");
    assert_eq!(baseline["measured_value"]["advancement_verified"], false);

    let previous = *fixture.ancestry.last().unwrap();
    let (head, next_root) = advance_source(&fixture.source, previous).await;
    let advanced_source = directory_bytes(&fixture.source_dir);

    // A newer donor alone cannot prove replication or import anything.
    let behind = read_replication_gate(&fixture, QUERY, StatusCode::OK).await;
    assert_eq!(behind["status"], "red");
    assert_eq!(behind["measured_value"]["connectors_meeting_predicate"], 0);

    for published in [true, false] {
        let response = request_pull(
            Arc::clone(&fixture.recipient),
            &body,
            Some("Bearer topsecret"),
            Some("z:owner"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .unwrap();
        let receipt: ConnectorStatePullResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(receipt.root_object_id, next_root);
        assert_eq!(receipt.object_count, 4);
        assert!(receipt.replica_only);
        assert_eq!(receipt.replica_root_published, published);
    }
    let reader = fixture.replica_reader();
    assert_eq!(reader.read_root().await.unwrap().unwrap().0, next_root);
    let ancestry = reader.read_chain(None, 8).await.unwrap();
    assert_eq!(ancestry.len(), 3);
    assert_eq!(ancestry[2].0, head);
    assert_eq!(ancestry[2].1.prev, Some(previous));
    let advanced = read_replication_gate(&fixture, QUERY, StatusCode::OK).await;
    let measurement = &advanced["measured_value"];
    assert_eq!(measurement["advancement_verified"], true);
    assert_eq!(measurement["last_replicated_seq"], 2);
    assert_eq!(measurement["replica_count"], 2);
    assert_eq!(measurement["connectors_meeting_predicate"], 1);
    assert_eq!(measurement["node_count"], 2);
    // A single donor proves progress but cannot satisfy the three-node floor.
    assert_eq!(advanced["status"], "red");
    assert_eq!(fixture.mesh_requests.load(Ordering::SeqCst), 9);
    assert_eq!(directory_bytes(&fixture.source_dir), advanced_source);
    assert!(fixture.recipient.registry.inventory().await.is_empty());
    fixture.stop().await;
}

async fn advance_source(source: &DurableObjectStore, previous: ObjectId) -> (ObjectId, ObjectId) {
    let lease = ObjectId::from_bytes([0x17; 32]);
    let mut state = ConnectorStateObject {
        header: header(
            FcpStoreConnectorStateStore::state_object_schema_id(),
            vec![lease, previous],
            1_800_200_003,
        ),
        connector_id: transfer_scope().connector_id,
        instance_id: None,
        zone_id: transfer_scope().zone_id,
        prev: Some(previous),
        seq: 2,
        state_cbor: vec![0xa1, 0x61, b'n', 2],
        updated_at: 1_800_200_003,
        lease_seq: 17,
        lease_object_id: lease,
        writer_public_key: [0; 32],
        signature: Signature::zero(),
    };
    state.sign_with(&signing_key(0x51)).unwrap();
    let state = stored(&state.header, &state);
    let head = state.object_id;
    source.put(state).await.unwrap();
    let root = ConnectorStateRoot {
        header: header(
            FcpStoreConnectorStateStore::root_schema_id(),
            vec![head],
            1_800_200_004,
        ),
        connector_id: transfer_scope().connector_id,
        instance_id: None,
        zone_id: transfer_scope().zone_id,
        model: ConnectorStateModel::SingletonWriter,
        head: Some(head),
        state_schema_version: 1,
    };
    let root = stored(&root.header, &root);
    let next_root = root.object_id;
    source.put(root).await.unwrap();
    (head, next_root)
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn live_replication_requires_the_same_advancing_root_on_three_independent_stores() {
    const QUERY: &str = "live_replication=true&zone=z:work&min_connectors=1&replica_count=3";
    const SECOND: &str = "second-follow";

    async fn sync_primary(fixture: &LiveTransfer) {
        let response = request_pull(
            Arc::clone(&fixture.recipient),
            &json!({"sync": sync_request()}),
            Some("Bearer topsecret"),
            Some("z:owner"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    let mut fixture = LiveTransfer::start_with_authority(writer_pin(), false, true).await;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("second-source");
    let second = DurableObjectStore::open(DurableObjectStoreConfig::new(&path)).unwrap();
    let (initial, ancestry) = seed_source(&second).await;
    assert_eq!(initial, fixture.request.request.root_object_id);
    let mut export = follow_grant(ConnectorStateTransferDirection::Export, "recipient");
    export.grant_id = SECOND.to_owned();
    let service = open_service(
        TransferConfig {
            replica_root: None,
            stores: vec![store_config(Some(path), false, writer_pin())],
            grants: vec![],
            follow_grants: vec![export],
        },
        &private_bind(),
    )
    .unwrap();
    let (endpoint, requests, shutdown, server) =
        LiveTransfer::serve_donor(service, "second", 0xd2).await;
    let recipient = Arc::get_mut(&mut fixture.recipient).unwrap();
    let mut import = follow_grant(ConnectorStateTransferDirection::Import, "second");
    import.grant_id = SECOND.to_owned();
    Arc::get_mut(recipient.connector_state_replication.as_mut().unwrap())
        .unwrap()
        .add_follow_grant(import)
        .unwrap();
    recipient.mesh = Some(Arc::new(
        MeshRouter::new(MeshRoutingSettings {
            node_id: TailscaleNodeId::new("recipient"),
            signing_key: signing_key(0xc1),
            peers_json: json!([
                {
                    "node_id": "donor",
                    "endpoint": fixture.donor_endpoint,
                    "public_key_hex": hex::encode(signing_key(0xd1).verifying_key().to_bytes()),
                },
                {
                    "node_id": "second",
                    "endpoint": endpoint,
                    "public_key_hex": hex::encode(signing_key(0xd2).verifying_key().to_bytes()),
                }
            ])
            .to_string(),
            forward_timeout: Duration::from_secs(5),
        })
        .unwrap(),
    ));

    sync_primary(&fixture).await;
    let baseline = read_replication_gate(&fixture, QUERY, StatusCode::OK).await;
    assert_eq!(baseline["status"], "skip", "{baseline}");
    assert_eq!(baseline["measured_value"]["node_count"], 3);

    let previous = *ancestry.last().unwrap();
    let advanced = advance_source(&fixture.source, previous).await;
    sync_primary(&fixture).await;
    let behind = read_replication_gate(&fixture, QUERY, StatusCode::OK).await;
    assert_eq!(behind["status"], "red", "{behind}");
    assert_eq!(behind["measured_value"]["replica_count"], 2);

    // The second donor must actually retain the new history. The recipient
    // already matches the first donor, so no further sync should be necessary.
    assert_eq!(advance_source(&second, previous).await, advanced);
    let gate = read_replication_gate(&fixture, QUERY, StatusCode::OK).await;
    assert_eq!(gate["status"], "green", "{gate}");
    assert_eq!(gate["measured_value"]["node_count"], 3);
    assert_eq!(gate["measured_value"]["replica_count"], 3);
    assert_eq!(gate["measured_value"]["last_replicated_seq"], 2);
    assert_eq!(requests.load(Ordering::SeqCst), 3);
    shutdown.send(true).unwrap();
    server.await.unwrap().unwrap();
    fixture.stop().await;
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn exact_root_grants_cannot_be_used_for_discovery_or_sync() {
    let fixture = LiveTransfer::start(writer_pin()).await;
    let gate = read_replication_gate(
        &fixture,
        "live_replication=true&zone=z:work",
        StatusCode::OK,
    )
    .await;
    assert_eq!(gate["status"], "skip");
    assert_eq!(fixture.mesh_requests.load(Ordering::SeqCst), 0);
    let request = sync_request();
    let source = directory_bytes(&fixture.source_dir);
    let replica = directory_bytes(&fixture.replica_dir());
    let response = request_pull(
        Arc::clone(&fixture.recipient),
        &json!({"sync": &request}),
        Some("Bearer topsecret"),
        Some("z:owner"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(fixture.mesh_requests.load(Ordering::SeqCst), 0);
    let router = fixture.recipient.mesh.as_ref().unwrap();
    let peer = router
        .state_transfer_peer(&TailscaleNodeId::new("donor"))
        .unwrap();
    let reply = router
        .forward_connector_state_discover(&peer, request.request.to_json().unwrap())
        .await
        .unwrap();
    assert_eq!(reply.status, StatusCode::FORBIDDEN.as_u16());
    assert!(
        !reply
            .body_json
            .contains(&fixture.request.request.root_object_id.to_string())
    );
    assert_eq!(directory_bytes(&fixture.replica_dir()), replica);
    assert_eq!(directory_bytes(&fixture.source_dir), source);
    fixture.stop().await;
}

#[test]
fn follow_wire_never_downgrades_mixed_exact_or_inspection_authority() {
    let wire = json!({"sync": sync_request()});
    assert!(matches!(
        serde_json::from_value::<StatePullCommand>(wire.clone()).unwrap(),
        StatePullCommand::Sync(_)
    ));
    for extra in [
        "inspect",
        "inspect_follow",
        "candidates",
        "peer_node",
        "request",
    ] {
        let mut ambiguous = wire.clone();
        ambiguous[extra] = json!({});
        assert!(serde_json::from_value::<StatePullCommand>(ambiguous).is_err());
    }
    let mut root_override = wire;
    root_override["sync"]["request"]["root_object_id"] = json!(ObjectId::from_bytes([0x33; 32]));
    assert!(serde_json::from_value::<StatePullCommand>(root_override).is_err());
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn follow_inspection_recovers_retained_head_without_donor_io_or_import() {
    let mut fixture = LiveTransfer::start_with_authority(writer_pin(), false, true).await;
    let request = ConnectorStateFollowInspectionRequest {
        inspect_follow: sync_request(),
    };
    let before = directory_bytes(&fixture.replica_dir());
    let source = directory_bytes(&fixture.source_dir);
    for (authorization, zone) in [
        (None, None),
        (Some("Bearer wrong-token"), Some("z:owner")),
        (Some("Bearer topsecret"), Some("z:work")),
    ] {
        let response = request_pull(
            Arc::clone(&fixture.recipient),
            &request,
            authorization,
            zone,
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    let empty = request_pull(
        Arc::clone(&fixture.recipient),
        &request,
        Some("Bearer topsecret"),
        Some("z:owner"),
    )
    .await;
    assert_eq!(empty.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(empty.into_body(), 16 * 1024)
        .await
        .unwrap();
    let receipt: ConnectorStateFollowInspectionResponse = serde_json::from_slice(&bytes).unwrap();
    receipt.validate_for(&request.inspect_follow).unwrap();
    assert_eq!(
        receipt.status,
        fcp_host::ConnectorStateFollowInspectionStatus::NoRetainedRoot
    );
    assert_eq!(receipt.root_object_id, None);
    assert_eq!(fixture.mesh_requests.load(Ordering::SeqCst), 0);
    assert_eq!(directory_bytes(&fixture.replica_dir()), before);

    // Model a successful synchronization whose response was lost to the
    // operator. Inspection discovers the retained identity without another sync.
    let synchronized = request_pull(
        Arc::clone(&fixture.recipient),
        &json!({"sync": sync_request()}),
        Some("Bearer topsecret"),
        Some("z:owner"),
    )
    .await;
    assert_eq!(synchronized.status(), StatusCode::OK);
    drop(synchronized);
    let requests = fixture.mesh_requests.load(Ordering::SeqCst);
    assert_eq!(requests, 2);
    Arc::get_mut(&mut fixture.recipient).unwrap().mesh = None;
    for restart in [false, true] {
        if restart {
            fixture.restart_recipient_with_authority(true);
        }
        let retained = directory_bytes(&fixture.replica_dir());
        let inspected = request_pull(
            Arc::clone(&fixture.recipient),
            &request,
            Some("Bearer topsecret"),
            Some("z:owner"),
        )
        .await;
        assert_eq!(inspected.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(inspected.into_body(), 16 * 1024)
            .await
            .unwrap();
        let receipt: ConnectorStateFollowInspectionResponse =
            serde_json::from_slice(&bytes).unwrap();
        receipt.validate_for(&request.inspect_follow).unwrap();
        assert_eq!(
            receipt.status,
            fcp_host::ConnectorStateFollowInspectionStatus::Verified
        );
        assert_eq!(
            receipt.root_object_id,
            Some(fixture.request.request.root_object_id)
        );
        assert_eq!(receipt.object_count, 3);
        assert!(receipt.replica_only);
        assert!(fixture.recipient.registry.inventory().await.is_empty());
        assert_eq!(fixture.mesh_requests.load(Ordering::SeqCst), requests);
        assert_eq!(directory_bytes(&fixture.replica_dir()), retained);
        assert_eq!(directory_bytes(&fixture.source_dir), source);
    }
    fixture.stop().await;
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn follow_inspection_requires_follow_authority_and_matching_path() {
    let fixture = LiveTransfer::start(writer_pin()).await;
    let request = ConnectorStateFollowInspectionRequest {
        inspect_follow: sync_request(),
    };
    let retained = directory_bytes(&fixture.replica_dir());
    let response = request_pull(
        Arc::clone(&fixture.recipient),
        &request,
        Some("Bearer topsecret"),
        Some("z:owner"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let error = inspect_follow(
        fixture.recipient.connector_state_replication.as_deref(),
        "fcp.other:utility:1.0.0",
        request,
    )
    .await
    .unwrap_err();
    assert_eq!(error.0, StatusCode::BAD_REQUEST);
    assert_eq!(fixture.mesh_requests.load(Ordering::SeqCst), 0);
    assert_eq!(directory_bytes(&fixture.replica_dir()), retained);
    fixture.stop().await;
}

#[test]
fn follow_inspection_wire_refuses_mixed_commands_and_root_overrides() {
    let wire = json!({"inspect_follow": sync_request()});
    assert!(matches!(
        serde_json::from_value::<StatePullCommand>(wire.clone()).unwrap(),
        StatePullCommand::FollowInspection(_)
    ));
    for extra in ["sync", "inspect", "peer_node", "request", "candidates"] {
        let mut ambiguous = wire.clone();
        ambiguous[extra] = json!({});
        assert!(serde_json::from_value::<StatePullCommand>(ambiguous).is_err());
    }
    let mut root_override = wire;
    root_override["inspect_follow"]["request"]["root_object_id"] =
        json!(ObjectId::from_bytes([0x33; 32]));
    assert!(serde_json::from_value::<StatePullCommand>(root_override).is_err());
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn donor_exports_state_committed_after_startup_without_restarting_either_host() {
    let mut fixture = LiveTransfer::start_with_pending_source(writer_pin(), true).await;
    let before_publication = directory_bytes(&fixture.source_dir);
    let empty_replica = directory_bytes(&fixture.replica_dir());
    let response = request_pull(
        Arc::clone(&fixture.recipient),
        &fixture.request,
        Some("Bearer topsecret"),
        Some("z:owner"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(directory_bytes(&fixture.source_dir), before_publication);
    assert_eq!(directory_bytes(&fixture.replica_dir()), empty_replica);

    // The failed export must not pin its incomplete startup view or cache a
    // permanent miss. Publish through the existing writer, not a new donor.
    let (root, _) = seed_source(&fixture.source).await;
    assert_eq!(root, fixture.request.request.root_object_id);
    let after_publication = directory_bytes(&fixture.source_dir);
    let result = successful_pull(Arc::clone(&fixture.recipient), &fixture.request).await;
    assert!(result.replica_root_published);
    assert_eq!(result.object_count, 3);
    fixture.assert_ancestry().await;
    assert_eq!(directory_bytes(&fixture.source_dir), after_publication);
    assert!(
        DurableObjectStore::open(DurableObjectStoreConfig::new(&fixture.source_dir)).is_err(),
        "refresh must never acquire a second writer"
    );
    fixture.restart_recipient();
    fixture.assert_ancestry().await;
    fixture.stop().await;
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn exact_root_pull_uses_signed_mesh_and_retains_ancestry_across_restart() {
    let mut fixture = LiveTransfer::start(writer_pin()).await;
    let source_before = directory_bytes(&fixture.source_dir);
    let empty_replica = directory_bytes(&fixture.replica_dir());

    for (authorization, zone) in [
        (None, None),
        (Some("Bearer wrong-token"), Some("z:owner")),
        (Some("Bearer topsecret"), None),
        (Some("Bearer topsecret"), Some("z:work")),
    ] {
        let response = request_pull(
            Arc::clone(&fixture.recipient),
            &fixture.request,
            authorization,
            zone,
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(
        fixture.mesh_requests.load(Ordering::SeqCst),
        0,
        "admin denial must precede all mesh work"
    );
    assert_eq!(directory_bytes(&fixture.replica_dir()), empty_replica);

    let response = successful_pull(Arc::clone(&fixture.recipient), &fixture.request).await;
    assert_eq!(
        response.root_object_id,
        fixture.request.request.root_object_id
    );
    assert_eq!(response.scope, transfer_scope());
    assert_eq!(response.object_count, 3, "root and two signed ancestors");
    assert!(response.replica_root_published);
    assert!(response.replica_only);
    assert!(response.canonical_bytes > 0);
    assert!(response.wire_bytes <= transfer_limits().max_wire_bytes);
    assert_eq!(fixture.mesh_requests.load(Ordering::SeqCst), 1);
    assert!(
        fixture.recipient.registry.inventory().await.is_empty(),
        "replication cannot launch a connector"
    );
    fixture.assert_ancestry().await;
    assert_eq!(
        directory_bytes(&fixture.source_dir),
        source_before,
        "donor must never repair or mutate the canonical store"
    );
    assert!(
        fixture
            .source
            .get(&fixture.request.request.root_object_id)
            .await
            .is_ok()
    );
    assert!(
        DurableObjectStore::open(DurableObjectStoreConfig::new(&fixture.source_dir)).is_err(),
        "donor export must preserve the canonical writer's ownership"
    );

    let retained = directory_bytes(&fixture.replica_dir());
    let mut wrong_root = fixture.request.clone();
    wrong_root.request.root_object_id = ObjectId::from_bytes([0xee; 32]);
    let mut wrong_zone = fixture.request.clone();
    wrong_zone.request.scope.zone_id = ZoneId::owner();
    let mut wrong_instance = fixture.request.clone();
    wrong_instance.request.scope.instance_id = Some(InstanceId::new());
    let mut wrong_peer = fixture.request.clone();
    wrong_peer.peer_node = "unconfigured-donor".to_owned();
    for request in [wrong_root, wrong_zone, wrong_instance, wrong_peer] {
        let response = request_pull(
            Arc::clone(&fixture.recipient),
            &request,
            Some("Bearer topsecret"),
            Some("z:owner"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(directory_bytes(&fixture.replica_dir()), retained);
    }
    assert_eq!(
        fixture.mesh_requests.load(Ordering::SeqCst),
        1,
        "local exact grant rejection must not contact a donor"
    );

    let ungranted = Arc::new(AppState {
        mesh: Some(LiveTransfer::recipient_router(
            "ungranted-recipient",
            0xc2,
            &fixture.donor_endpoint,
        )),
        ..(*fixture.recipient).clone()
    });
    let response = request_pull(
        ungranted,
        &fixture.request,
        Some("Bearer topsecret"),
        Some("z:owner"),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::BAD_GATEWAY,
        "an authenticated mesh member still needs its own export grant"
    );
    assert_eq!(fixture.mesh_requests.load(Ordering::SeqCst), 2);
    assert_eq!(directory_bytes(&fixture.replica_dir()), retained);

    let mut too_small = fixture.request.clone();
    too_small.request.limits.max_objects = 1;
    let response = request_pull(
        Arc::clone(&fixture.recipient),
        &too_small,
        Some("Bearer topsecret"),
        Some("z:owner"),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::BAD_GATEWAY,
        "incomplete ancestry is never a successful bounded export"
    );
    assert_eq!(fixture.mesh_requests.load(Ordering::SeqCst), 3);
    assert_eq!(directory_bytes(&fixture.replica_dir()), retained);

    fixture.restart_recipient();
    fixture.assert_ancestry().await;
    assert_eq!(directory_bytes(&fixture.replica_dir()), retained);
    let response = successful_pull(Arc::clone(&fixture.recipient), &fixture.request).await;
    assert!(
        !response.replica_root_published,
        "retry after restart must recognize the already retained exact root"
    );
    assert!(response.replica_only);
    assert_eq!(directory_bytes(&fixture.replica_dir()), retained);
    assert_eq!(directory_bytes(&fixture.source_dir), source_before);
    fixture.stop().await;
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn signed_mesh_reply_cannot_override_replica_writer_pins() {
    let wrong_writer = signing_key(0x52).verifying_key().to_bytes();
    let mut fixture = LiveTransfer::start(wrong_writer).await;
    let empty_replica = directory_bytes(&fixture.replica_dir());
    let source_before = directory_bytes(&fixture.source_dir);
    let response = request_pull(
        Arc::clone(&fixture.recipient),
        &fixture.request,
        Some("Bearer topsecret"),
        Some("z:owner"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        fixture.mesh_requests.load(Ordering::SeqCst),
        1,
        "validate the writer pins after a real authenticated donor response"
    );
    assert_eq!(
        directory_bytes(&fixture.replica_dir()),
        empty_replica,
        "untrusted state must not persist even before root publication"
    );
    assert!(
        fixture
            .replica_reader()
            .read_root()
            .await
            .expect("empty replica remains readable")
            .is_none()
    );
    assert_eq!(directory_bytes(&fixture.source_dir), source_before);

    // An operator may correct the pins on restart; a rejected transfer must
    // neither poison durable recovery nor install a conflicting partial root.
    fixture.recipient_writer = writer_pin();
    fixture.restart_recipient();
    let response = successful_pull(Arc::clone(&fixture.recipient), &fixture.request).await;
    assert!(response.replica_root_published);
    fixture.assert_ancestry().await;
    fixture.stop().await;
}

#[test]
fn state_transfer_refuses_public_plaintext_before_creating_replica_storage() {
    let directory = tempfile::tempdir().expect("ingress fixture");
    let replica_root = directory.path().join("must-not-be-created");
    for address in ["0.0.0.0:8750", "[::]:8750", "100.64.0.2:8750"] {
        let config = recipient_config(
            &replica_root,
            ObjectId::from_bytes([0x33; 32]),
            writer_pin(),
        );
        let error = open_service(
            config,
            &BindTarget::Tcp(address.parse().expect("public bind")),
        )
        .err()
        .expect("public plaintext listener must be rejected");
        assert!(error.to_string().contains("loopback or Unix-socket"));
        assert!(
            !replica_root.exists(),
            "ingress refusal must precede persistent side effects"
        );
    }
    assert!(require_private_ingress(&private_bind()).is_ok());
    assert!(
        require_private_ingress(&BindTarget::Tcp("[::1]:0".parse().expect("IPv6 loopback")))
            .is_ok()
    );
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn state_transfer_donor_enforces_combined_disk_and_live_object_budgets() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let mac = [0x76; 32];
    let mut config = DurableObjectStoreConfig::new(path);
    config.mac_key = Some(mac);
    config.checkpoint_after_ops = 0;
    let source = DurableObjectStore::open(config).unwrap();
    let (root, _) = seed_source(&source).await;
    source.checkpoint().await.unwrap();
    // Charge WAL input even when replay does not grow the recovered objects.
    source
        .set_retention(&root, RetentionClass::Pinned)
        .await
        .unwrap();
    let files = directory_bytes(path);
    let snapshot = files["objects.snapshot.json"].len() as u64;
    let wal = files["objects.wal.jsonl"].len() as u64;
    assert!(snapshot > 0 && wal > 0);
    let encoded = snapshot + wal;
    let live = source.storage_used().await;
    assert!(live > 1);

    let donor = |recovery_bytes, live_bytes, mac_key| {
        let mut store = store_config(Some(path.to_owned()), false, writer_pin());
        store.source_max_recovery_bytes = recovery_bytes;
        store.max_store_bytes = live_bytes;
        store.source_mac_key_hex = Some(hex::encode(mac_key));
        open_service(
            TransferConfig {
                replica_root: None,
                stores: vec![store],
                grants: vec![grant(
                    ConnectorStateTransferDirection::Export,
                    "recipient",
                    root,
                )],
                follow_grants: vec![],
            },
            &private_bind(),
        )
    };
    for (budget, quota, key) in [
        (encoded - 1, live, mac),
        (encoded, live - 1, mac),
        (encoded, live, [0x77; 32]),
    ] {
        assert!(matches!(
            donor(Some(budget), quota, key),
            Err(HostError::Unavailable(_))
        ));
    }
    let request = ConnectorStateExportRequest {
        grant_id: GRANT.to_owned(),
        scope: transfer_scope(),
        root_object_id: root,
        limits: transfer_limits(),
    };
    for budget in [Some(encoded), None] {
        let service =
            donor(budget, live, mac).expect("exact limits and legacy default admit the source");
        let wire = service
            .export_for_peer("recipient", &request, || Ok(()))
            .await
            .unwrap();
        let response: serde_json::Value = serde_json::from_str(&wire).unwrap();
        assert_eq!(response["request"]["root_object_id"], json!(root));
        assert_eq!(response["bundle"]["objects"].as_array().unwrap().len(), 3);
    }
    assert_eq!(directory_bytes(path), files);
}

#[fcp_async_core::runtime::test]
async fn refreshed_donor_keeps_mac_and_recovery_limits_and_cached_exports_immutable() {
    use std::io::Write;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("source");
    let mac = [0x35; 32];
    let mut config = DurableObjectStoreConfig::new(&path);
    config.mac_key = Some(mac);
    config.checkpoint_after_ops = 0;
    let source = DurableObjectStore::open(config).unwrap();
    let (root, _) = seed_source(&source).await;
    source.checkpoint().await.unwrap();
    let initial_bytes = directory_bytes(&path);
    let exact_budget = initial_bytes["objects.snapshot.json"].len() as u64
        + initial_bytes
            .get("objects.wal.jsonl")
            .map_or(0, |bytes| bytes.len() as u64);
    let donor = |budget| {
        let mut store = store_config(Some(path.clone()), false, writer_pin());
        store.source_mac_key_hex = Some(hex::encode(mac));
        store.source_max_recovery_bytes = budget;
        open_service(
            TransferConfig {
                replica_root: None,
                stores: vec![store],
                grants: vec![grant(
                    ConnectorStateTransferDirection::Export,
                    "recipient",
                    root,
                )],
                follow_grants: vec![],
            },
            &private_bind(),
        )
        .unwrap()
    };
    let bounded = donor(Some(exact_budget));
    let cached = donor(None);
    let request = ConnectorStateExportRequest {
        grant_id: GRANT.to_owned(),
        scope: transfer_scope(),
        root_object_id: root,
        limits: transfer_limits(),
    };
    bounded
        .export_for_peer("recipient", &request, || Ok(()))
        .await
        .unwrap();
    let page = json!({
        "schema_version": "fcp.host.state-transfer-page.v1",
        "export": request,
        "offset": 0,
        "wire_digest": null,
    })
    .to_string();
    let first_page = cached
        .export_transfer_for_peer("recipient", &page, || Ok(()))
        .await
        .unwrap();

    // A real append after startup is charged to the original recovery limit,
    // even though it does not increase the live root's object count.
    source
        .set_retention(&root, RetentionClass::Pinned)
        .await
        .unwrap();
    let after_append = directory_bytes(&path);
    assert!(
        bounded
            .export_for_peer("recipient", &request, || Ok(()))
            .await
            .is_err()
    );
    assert_eq!(directory_bytes(&path), after_append);
    cached
        .export_for_peer("recipient", &request, || Ok(()))
        .await
        .unwrap();

    // Break the authenticated envelope after startup. Uncached exports must
    // reopen and refuse it without repair; the already verified immutable page
    // remains usable, subject to the same current grant and transport checks.
    let mut wal = std::fs::OpenOptions::new()
        .append(true)
        .open(path.join("objects.wal.jsonl"))
        .unwrap();
    wal.write_all(b"invalid-mac-envelope\n").unwrap();
    wal.sync_all().unwrap();
    let damaged = directory_bytes(&path);
    assert!(
        cached
            .export_for_peer("recipient", &request, || Ok(()))
            .await
            .is_err()
    );
    assert_eq!(
        cached
            .export_transfer_for_peer("recipient", &page, || Ok(()))
            .await
            .unwrap(),
        first_page
    );
    assert!(
        cached
            .export_transfer_for_peer("recipient", &page, || {
                Err(HostError::PreflightFailed("peer removed".to_owned()))
            })
            .await
            .is_err()
    );
    assert!(matches!(
        cached
            .export_for_peer("ungranted-peer", &request, || Ok(()))
            .await,
        Err(HostError::PreflightFailed(_))
    ));
    assert_eq!(directory_bytes(&path), damaged);
}

#[test]
fn state_transfer_donor_rejects_invalid_or_misplaced_recovery_limits() {
    let directory = tempfile::tempdir().unwrap();
    let source_dir = directory.path().join("missing-source");
    let replica_root = directory.path().join("replica");
    for (source, limit) in [
        (Some(source_dir.clone()), 0),
        (Some(source_dir), 1024 * 1024 * 1024 + 1),
        (None, 1),
    ] {
        let mut store = store_config(source, true, writer_pin());
        store.source_max_recovery_bytes = Some(limit);
        let error = open_service(
            TransferConfig {
                replica_root: Some(replica_root.clone()),
                stores: vec![store],
                grants: vec![],
                follow_grants: vec![],
            },
            &private_bind(),
        )
        .err()
        .expect("invalid source budget");
        assert!(
            matches!(error, HostError::InvalidFilter(reason) if reason.contains("source_max_recovery_bytes"))
        );
        assert!(!replica_root.exists());
    }
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn replica_restart_checks_recovery_limits_and_ids_before_repairing_wal() {
    use std::io::Write;

    let directory = tempfile::tempdir().unwrap();
    let path = replica_objects_dir(directory.path(), &transfer_scope()).unwrap();
    let mut durable = DurableObjectStoreConfig::new(&path);
    durable.mac_key = Some(blake3::derive_key(
        "fcp.host.connector-state-replica.wal.v1",
        object_key().as_bytes(),
    ));
    durable.checkpoint_after_ops = 0;
    let writer = DurableObjectStore::open(durable.clone()).unwrap();
    let (root, _) = seed_source(&writer).await;
    writer.checkpoint().await.unwrap();
    writer
        .set_retention(&root, RetentionClass::Pinned)
        .await
        .unwrap();
    let live = writer.storage_used().await;
    let valid = directory_bytes(&path);
    let reopen = |budget, quota| {
        let mut config = recipient_config(directory.path(), root, writer_pin());
        config.stores[0].replica_max_recovery_bytes = Some(budget);
        config.stores[0].max_store_bytes = quota;
        open_service(config, &private_bind())
    };
    assert!(matches!(
        reopen(u64::MAX, live),
        Err(HostError::Unavailable(_))
    ));
    drop(writer);

    let wal = path.join("objects.wal.jsonl");
    let append_torn_tail = || {
        let mut file = std::fs::OpenOptions::new().append(true).open(&wal).unwrap();
        file.write_all(b"{\"version\":").unwrap();
        file.sync_all().unwrap();
    };
    append_torn_tail();
    let torn = directory_bytes(&path);
    let encoded = (torn["objects.snapshot.json"].len() + torn["objects.wal.jsonl"].len()) as u64;
    for (budget, quota) in [(encoded - 1, live), (encoded, live - 1)] {
        assert!(matches!(
            reopen(budget, quota),
            Err(HostError::Unavailable(_))
        ));
        assert_eq!(directory_bytes(&path), torn);
    }
    let recovered = reopen(encoded, live).expect("admitted recovery repairs only the torn tail");
    assert_eq!(directory_bytes(&path), valid);
    let inspection = recovered
        .inspect_replica(&ConnectorStatePullRequest {
            peer_node: "donor".to_owned(),
            request: ConnectorStateExportRequest {
                grant_id: GRANT.to_owned(),
                scope: transfer_scope(),
                root_object_id: root,
                limits: transfer_limits(),
            },
        })
        .await
        .unwrap();
    assert_eq!(inspection.object_count, 3);
    assert!(DurableObjectStore::open(durable.clone()).is_err());
    drop(recovered);

    // A valid WAL MAC does not establish that an object's ID matches its contents.
    let writer = DurableObjectStore::open(durable).unwrap();
    let mut forged = writer.get(&root).await.unwrap();
    forged.object_id = ObjectId::from_bytes([0xfa; 32]);
    writer.put(forged).await.unwrap();
    drop(writer);
    append_torn_tail();
    let invalid = directory_bytes(&path);
    assert!(matches!(
        reopen(u64::MAX, STORE_QUOTA),
        Err(HostError::Unavailable(_))
    ));
    assert_eq!(directory_bytes(&path), invalid);
}

#[test]
fn replica_recovery_limit_requires_a_retained_store_and_a_positive_budget() {
    let directory = tempfile::tempdir().unwrap();
    let replica_root = directory.path().join("replica");
    for (retain, budget) in [(false, 10), (true, 0)] {
        let mut store = store_config(
            Some(directory.path().join("missing-source")),
            retain,
            writer_pin(),
        );
        store.replica_max_recovery_bytes = Some(budget);
        let error = open_service(
            TransferConfig {
                replica_root: Some(replica_root.clone()),
                stores: vec![store],
                grants: vec![],
                follow_grants: vec![],
            },
            &private_bind(),
        )
        .err()
        .expect("invalid replica budget");
        assert!(
            matches!(error, HostError::InvalidFilter(reason) if reason.contains("replica_max_recovery_bytes"))
        );
        assert!(!replica_root.exists());
    }
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn state_transfer_refuses_remote_plaintext_even_with_a_valid_local_grant() {
    let fixture = LiveTransfer::start(writer_pin()).await;
    let empty_replica = directory_bytes(&fixture.replica_dir());
    for endpoint in [
        "http://100.64.0.2:8750",
        "http://localhost:8750",
        "http://donor.example:8750",
    ] {
        let recipient = Arc::new(AppState {
            mesh: Some(LiveTransfer::recipient_router("recipient", 0xc1, endpoint)),
            ..(*fixture.recipient).clone()
        });
        let response = request_pull(
            recipient,
            &fixture.request,
            Some("Bearer topsecret"),
            Some("z:owner"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(directory_bytes(&fixture.replica_dir()), empty_replica);
    }
    assert_eq!(fixture.mesh_requests.load(Ordering::SeqCst), 0);
    fixture.stop().await;
}

#[test]
fn pull_command_preserves_single_wire_and_never_downgrades_recovery_fields() {
    let single = ConnectorStatePullRequest {
        peer_node: "donor".to_owned(),
        request: ConnectorStateExportRequest {
            grant_id: GRANT.to_owned(),
            scope: transfer_scope(),
            root_object_id: ObjectId::from_bytes([0x33; 32]),
            limits: transfer_limits(),
        },
    };
    let single_wire = serde_json::to_value(&single).expect("single wire");
    assert!(matches!(
        serde_json::from_value::<StatePullCommand>(single_wire.clone()).unwrap(),
        StatePullCommand::Single(_)
    ));
    let recovery_wire = json!({"candidates": [single]});
    let decoded: StatePullCommand = serde_json::from_value(recovery_wire.clone()).unwrap();
    let StatePullCommand::Recovery(plan) = decoded else {
        panic!("recovery plan was downgraded");
    };
    plan.validate().expect("bounded defaults");
    assert_eq!(plan.attempt_timeout_ms, 10_000);
    assert_eq!(plan.total_timeout_ms, 60_000);

    let mut ambiguous = single_wire;
    ambiguous["candidates"] = recovery_wire["candidates"].clone();
    assert!(serde_json::from_value::<StatePullCommand>(ambiguous).is_err());
    let mut extra_authority = recovery_wire;
    extra_authority["allow_untrusted_donors"] = json!(true);
    assert!(serde_json::from_value::<StatePullCommand>(extra_authority).is_err());
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn recovery_admin_route_fails_over_and_preserves_durable_ancestry() {
    let mut fixture = LiveTransfer::start(writer_pin()).await;
    // A held but unserved listener makes the first download genuinely stall.
    // Do not assume an unused port stays unused or fabricate a signed response.
    let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_endpoint = format!("http://{}", stalled_listener.local_addr().unwrap());
    let mut plan = fixture.recovery_plan(&stalled_endpoint);
    plan.candidates.swap(0, 1);
    let source_before = directory_bytes(&fixture.source_dir);
    let empty_replica = directory_bytes(&fixture.replica_dir());

    for (authorization, zone) in [
        (None, None),
        (Some("Bearer wrong-token"), Some("z:owner")),
        (Some("Bearer topsecret"), None),
        (Some("Bearer topsecret"), Some("z:work")),
    ] {
        let response =
            request_pull(Arc::clone(&fixture.recipient), &plan, authorization, zone).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    let mut missing_later_grant = plan.clone();
    missing_later_grant.candidates[1].request.grant_id = "not-configured".to_owned();
    let response = request_pull(
        Arc::clone(&fixture.recipient),
        &missing_later_grant,
        Some("Bearer topsecret"),
        Some("z:owner"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(fixture.mesh_requests.load(Ordering::SeqCst), 0);
    assert_eq!(directory_bytes(&fixture.replica_dir()), empty_replica);

    let response = request_pull(
        Arc::clone(&fixture.recipient),
        &plan,
        Some("Bearer topsecret"),
        Some("z:owner"),
    )
    .await;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024)
        .await
        .unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let receipt: ConnectorStateRecoveryResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        receipt.schema_version,
        CONNECTOR_STATE_RECOVERY_SCHEMA_VERSION
    );
    assert_eq!(receipt.attempts.len(), 2);
    assert_eq!(receipt.attempts[0].peer_node, "alternate");
    assert_eq!(
        receipt.attempts[0].outcome,
        ConnectorStateRecoveryOutcome::DownloadDeadline
    );
    assert_eq!(receipt.attempts[1].peer_node, "donor");
    assert_eq!(
        receipt.attempts[1].outcome,
        ConnectorStateRecoveryOutcome::Retained
    );
    assert_eq!(receipt.replica.peer_node, "donor");
    assert_eq!(receipt.replica.grant_id, GRANT);
    assert_eq!(receipt.replica.scope, transfer_scope());
    assert_eq!(
        receipt.replica.root_object_id,
        fixture.request.request.root_object_id
    );
    assert_eq!(receipt.replica.object_count, 3);
    assert!(receipt.replica.replica_only);
    assert!(receipt.replica.replica_root_published);
    assert_eq!(fixture.mesh_requests.load(Ordering::SeqCst), 1);
    assert!(fixture.recipient.registry.inventory().await.is_empty());
    fixture.assert_ancestry().await;
    assert_eq!(directory_bytes(&fixture.source_dir), source_before);
    fixture.restart_recipient();
    fixture.assert_ancestry().await;
    drop(stalled_listener);
    fixture.stop().await;
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn recovery_route_does_not_retry_an_import_rejected_by_writer_pins() {
    let wrong_writer = signing_key(0x52).verifying_key().to_bytes();
    let mut fixture = LiveTransfer::start(wrong_writer).await;
    let endpoint = fixture.donor_endpoint.clone();
    let plan = fixture.recovery_plan(&endpoint);
    let empty_replica = directory_bytes(&fixture.replica_dir());
    let response = request_pull(
        Arc::clone(&fixture.recipient),
        &plan,
        Some("Bearer topsecret"),
        Some("z:owner"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        fixture.mesh_requests.load(Ordering::SeqCst),
        1,
        "an import failure must not send even one request to the alternate"
    );
    assert_eq!(directory_bytes(&fixture.replica_dir()), empty_replica);
    assert!(
        fixture
            .replica_reader()
            .read_root()
            .await
            .unwrap()
            .is_none()
    );
    fixture.stop().await;
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn invalid_recovery_plans_and_oversized_bodies_never_contact_a_donor() {
    let mut fixture = LiveTransfer::start(writer_pin()).await;
    let endpoint = fixture.donor_endpoint.clone();
    let plan = fixture.recovery_plan(&endpoint);
    let empty_replica = directory_bytes(&fixture.replica_dir());
    for change in 0..4 {
        let mut invalid = plan.clone();
        match change {
            0 => invalid.candidates.clear(),
            1 => invalid.candidates[1].request.root_object_id = ObjectId::from_bytes([0xee; 32]),
            2 => invalid.candidates[1].request.scope.zone_id = ZoneId::private(),
            _ => invalid.total_timeout_ms = 60_001,
        }
        let response = request_pull(
            Arc::clone(&fixture.recipient),
            &invalid,
            Some("Bearer topsecret"),
            Some("z:owner"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let oversized = json!({"candidates": [], "padding": "x".repeat(PULL_REQUEST_MAX_BYTES)});
    let response = request_pull(
        Arc::clone(&fixture.recipient),
        &oversized,
        Some("Bearer topsecret"),
        Some("z:owner"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(fixture.mesh_requests.load(Ordering::SeqCst), 0);
    assert_eq!(directory_bytes(&fixture.replica_dir()), empty_replica);
    fixture.stop().await;
}
