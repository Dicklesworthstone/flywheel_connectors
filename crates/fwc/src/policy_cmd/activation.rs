//! Owner-authenticated activation and inspection of signed host policies.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use clap::Args;
use fcp_crypto::canonicalize::to_deterministic_cbor;
use fcp_host::{
    MAX_SIGNED_POLICY_BYTES as MAX_PACKAGE_BYTES, SIGNED_ZONE_POLICY_SCHEMA as ZONE_POLICY_SCHEMA,
    SignedPolicyActivation as ActivationPackage, SignedPolicyActivationResult as ActivationReceipt,
    SignedPolicyStatus as ActivePolicy,
};
use fcp_policy::{PolicyBundle, PolicyBundlePolicyRef, ZoneId, ZonePolicyObject};
use fcp_prelude::{ObjectEncryptionKind, compute_policy_bundle_hash};
use semver::Version;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::{HostAdminClient, mesh_inventory_credential, resolve_host_config};

const MAX_STATUS_BYTES: u64 = 64 * 1024;
const APPLY_PATH: &str = "/rpc/admin/policies/apply";

/// Arguments for activating a prepared bundle on the selected host.
#[derive(Args, Debug)]
pub struct ActivateArgs {
    /// Owner-signed policy bundle JSON.
    #[arg(long)]
    bundle: PathBuf,

    /// JSON map of object ID to the referenced ZonePolicy object.
    #[arg(long)]
    objects: PathBuf,

    /// Read the host owner bearer from this file; defaults to FCP_HOST_ADMIN_BEARER_TOKEN.
    #[arg(long, value_name = "PATH")]
    admin_token_file: Option<PathBuf>,

    /// Output the host's confirmed activation receipt as JSON.
    #[arg(long, default_value_t = true)]
    json: bool,
}

/// Arguments for inspecting the selected host's active signed policy.
#[derive(Args, Debug)]
pub struct ActiveArgs {
    /// Exact zone whose active policy should be inspected (for example z:work).
    #[arg(long)]
    zone: String,

    /// Read the host owner bearer from this file; defaults to FCP_HOST_ADMIN_BEARER_TOKEN.
    #[arg(long, value_name = "PATH")]
    admin_token_file: Option<PathBuf>,

    /// Output the host's current committed policy revision as JSON.
    #[arg(long, default_value_t = true)]
    json: bool,
}

pub(super) fn activate(args: &ActivateArgs, explicit_host: Option<&str>) -> Result<()> {
    let package = load_package(&args.bundle, &args.objects)?;
    let client = owner_client(explicit_host, args.admin_token_file.as_deref())?;
    let receipt = activate_package(&client, &package)?;
    super::output_json_or_human(&receipt, args.json)
}

pub(super) fn active(args: &ActiveArgs, explicit_host: Option<&str>) -> Result<()> {
    let zone: ZoneId = args.zone.parse().context("invalid policy zone")?;
    let client = owner_client(explicit_host, args.admin_token_file.as_deref())?;
    let status = query_active(&client, &zone)?;
    super::output_json_or_human(&status, args.json)
}

fn owner_client(
    explicit_host: Option<&str>,
    credential_file: Option<&Path>,
) -> Result<HostAdminClient> {
    let host = resolve_host_config(explicit_host)?
        .context("live policy access requires --host or a configured host context")?;
    owner_client_at(&host.endpoint, credential_file)
}

fn owner_client_at(endpoint: &str, credential_file: Option<&Path>) -> Result<HostAdminClient> {
    // Reject an unsuitable destination before opening the owner credential.
    // This shared transport disables redirects, retries and ambient proxies.
    drop(HostAdminClient::new_with_transport(endpoint, None, true).map_err(|_| {
        anyhow::anyhow!(
            "live policy access requires HTTPS, literal loopback HTTP, or a Unix socket with a valid host read deadline"
        )
    })?);
    let token = mesh_inventory_credential(credential_file).map_err(|_| {
        anyhow::anyhow!(
            "live policy access requires --admin-token-file or FCP_HOST_ADMIN_BEARER_TOKEN containing a bounded ASCII owner token"
        )
    })?;
    HostAdminClient::new_with_transport(endpoint, Some(token.as_str()), true)
        .map(|client| client.with_response_limit(MAX_STATUS_BYTES))
}

fn activate_package(
    client: &HostAdminClient,
    package: &ActivationPackage,
) -> Result<ActivationReceipt> {
    validate_package(package)?;
    // Exactly one mutation request. Losing its response cannot authorize retry.
    let receipt: ActivationReceipt = client
        .post_json_with_timeout(APPLY_PATH, package, client.read_timeout)
        .context("policy activation was not confirmed; inspect `fwc policy bundle active` on this host before attempting another activation")?;
    validate_status(&receipt.status, &package.bundle.zone_id)?;
    ensure!(
        receipt.status.initialized
            && receipt.status.usable
            && receipt.status.bundle_id.as_deref() == Some(package.bundle.bundle_id.as_str())
            && receipt.status.policy_seq == Some(package.bundle.policy_seq)
            && receipt.status.bundle_hash.as_deref() == Some(package.bundle.bundle_hash.as_str())
            && receipt.status.created_at == package.bundle.created_at,
        "host activation receipt does not confirm the submitted policy is usable; inspect the host's active revision before attempting another activation"
    );
    Ok(receipt)
}

fn query_active(client: &HostAdminClient, zone: &ZoneId) -> Result<ActivePolicy> {
    let encoded_zone: String =
        url::form_urlencoded::byte_serialize(zone.as_str().as_bytes()).collect();
    let path = format!("/rpc/admin/policies/{encoded_zone}");
    let status: ActivePolicy = client.get_json(&path)?;
    validate_status(&status, zone)?;
    Ok(status)
}

fn validate_status(status: &ActivePolicy, zone: &ZoneId) -> Result<()> {
    ensure!(
        &status.zone_id == zone,
        "host policy response belongs to a different zone"
    );
    let complete = status.bundle_id.as_ref().is_some_and(|id| !id.is_empty())
        && status.policy_seq.is_some_and(|sequence| sequence > 0)
        && status.bundle_hash.as_deref().is_some_and(valid_hash)
        && status
            .created_at
            .zip(status.activated_at)
            .is_some_and(|(created, activated)| {
                created.timestamp_millis() >= 0
                    && created.timestamp_millis() <= activated.timestamp_millis()
            })
        && status.revision > 0;
    let empty = !status.usable
        && status.bundle_id.is_none()
        && status.policy_seq.is_none()
        && status.bundle_hash.is_none()
        && status.created_at.is_none()
        && status.activated_at.is_none()
        && status.revision == 0;
    ensure!(
        if status.initialized { complete } else { empty },
        "host policy response has inconsistent activation evidence"
    );
    Ok(())
}

fn valid_hash(value: &str) -> bool {
    value
        .strip_prefix("blake3-256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn read_bounded_json<T: DeserializeOwned>(path: &Path, label: &str) -> Result<T> {
    let file =
        File::open(path).with_context(|| format!("failed to open {label} {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("failed to inspect {label}"))?;
    ensure!(metadata.is_file(), "{label} must be a regular file");
    ensure!(
        metadata.len() <= MAX_PACKAGE_BYTES as u64,
        "{label} exceeds the 1 MiB policy package limit"
    );
    let mut bytes = Vec::new();
    file.take(MAX_PACKAGE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {label}"))?;
    ensure!(
        bytes.len() <= MAX_PACKAGE_BYTES,
        "{label} exceeds the 1 MiB policy package limit"
    );
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("{label} is not valid policy JSON"))
}

fn load_package(bundle: &Path, objects: &Path) -> Result<ActivationPackage> {
    let package = ActivationPackage {
        bundle: read_bounded_json(bundle, "policy bundle")?,
        objects: read_bounded_json(objects, "policy objects")?,
    };
    validate_package(&package)?;
    Ok(package)
}

fn validate_package(package: &ActivationPackage) -> Result<()> {
    let bundle = &package.bundle;
    bundle.validate().context("invalid policy bundle")?;
    ensure!(
        bundle.policy_seq > 0,
        "live policy activation requires a positive policy sequence"
    );
    let created_at = bundle
        .created_at
        .context("live policy activation requires a signed creation time")?;
    let created_ms = u64::try_from(created_at.timestamp_millis())
        .context("signed policy creation time precedes the Unix epoch")?;
    ensure!(
        bundle.policies.len() == 1 && package.objects.len() == 1,
        "live policy activation requires exactly one resolved ZonePolicy object"
    );
    let reference = &bundle.policies[0];
    ensure!(
        reference.schema_id == ZONE_POLICY_SCHEMA,
        "live policy activation supports only {ZONE_POLICY_SCHEMA}"
    );
    let object = package
        .objects
        .get(&reference.object_id)
        .context("the objects map does not resolve the signed policy reference")?;
    let policy = decode_policy(object, &bundle.zone_id)?;
    let object_created_ms = policy
        .header
        .created_at
        .checked_mul(1000)
        .context("zone policy creation time is out of range")?;
    ensure!(
        object_created_ms <= created_ms,
        "zone policy object cannot be newer than its signed bundle"
    );
    if let Some(ttl) = policy.header.ttl_secs {
        let expiry = policy
            .header
            .created_at
            .checked_add(ttl)
            .and_then(|seconds| seconds.checked_mul(1000))
            .context("zone policy expiry is out of range")?;
        ensure!(
            expiry > created_ms,
            "zone policy must remain valid after the signed bundle's creation time"
        );
    }
    let bytes = to_deterministic_cbor(&policy).context("failed to encode the typed zone policy")?;
    ensure!(
        reference.object_hash == format!("blake3-256:{}", blake3::hash(&bytes).to_hex()),
        "resolved zone policy does not match its signed object hash"
    );
    ensure!(
        bundle.bundle_hash
            == compute_policy_bundle_hash(
                &bundle.bundle_id,
                &bundle.zone_id,
                bundle.policy_seq,
                bundle.created_at,
                bundle.previous_bundle.as_deref(),
                &bundle.policies,
            )?,
        "policy bundle content does not match its bundle hash"
    );
    ensure!(
        serde_json::to_vec(package)?.len() <= MAX_PACKAGE_BYTES,
        "the complete policy activation package exceeds 1 MiB"
    );
    Ok(())
}

fn validate_policy(policy: &ZonePolicyObject, zone: &ZoneId) -> Result<()> {
    ensure!(
        &policy.zone_id == zone && &policy.header.zone_id == zone,
        "zone policy and object header must both match the bundle zone"
    );
    ensure!(
        policy.header.schema.namespace == "fcp.core"
            && policy.header.schema.name == "ZonePolicy"
            && policy.header.schema.version == Version::new(1, 0, 0)
            && policy.header.encryption_kind == ObjectEncryptionKind::Plain,
        "zone policy header must use the plaintext fcp.core ZonePolicy 1.0.0 schema"
    );
    if let Some(budget) = &policy.usage_budget {
        fcp_host::BudgetPolicyEngine::validate_policy(budget)
            .context("zone policy has an invalid usage budget")?;
    }
    Ok(())
}

fn decode_policy(raw: &Value, zone: &ZoneId) -> Result<ZonePolicyObject> {
    let policy: ZonePolicyObject = serde_json::from_value(raw.clone())
        .map_err(|_| anyhow::anyhow!("referenced object is not a valid ZonePolicy"))?;
    let normalized = serde_json::to_value(&policy)?;
    require_supported_fields(raw, &normalized, "")?;
    validate_policy(&policy, zone)?;
    Ok(policy)
}

// Match the host's typed policy boundary before signing. Serde defaults may be
// omitted, but an unrecognized constraint must never disappear during hashing.
fn require_supported_fields(raw: &Value, normalized: &Value, path: &str) -> Result<()> {
    match (raw, normalized) {
        (Value::Object(raw), Value::Object(normalized)) => {
            for (key, value) in raw {
                let segment = key.replace('~', "~0").replace('/', "~1");
                let field = format!("{path}/{segment}");
                if let Some(expected) = normalized.get(key) {
                    require_supported_fields(value, expected, &field)?;
                } else if !(value.is_null()
                    && matches!(
                        field.as_str(),
                        "/usage_budget"
                            | "/requires_posture"
                            | "/header/ttl_secs"
                            | "/header/placement"
                            | "/header/provenance/elevation_token"
                    ))
                    && !(field == "/header/encryption_kind" && value.as_str() == Some("plain"))
                {
                    anyhow::bail!("zone policy contains unsupported fields");
                }
            }
        }
        (Value::Array(raw), Value::Array(normalized)) if raw.len() == normalized.len() => {
            for (raw, normalized) in raw.iter().zip(normalized) {
                require_supported_fields(raw, normalized, path)?;
            }
        }
        _ if raw == normalized => {}
        _ => anyhow::bail!("zone policy has a noncanonical field representation"),
    }
    Ok(())
}

pub(super) struct PreparedZonePolicy {
    pub(super) reference: PolicyBundlePolicyRef,
    pub(super) objects: BTreeMap<String, Value>,
}

pub(super) fn prepare_zone_policy(path: &Path, zone: &ZoneId) -> Result<PreparedZonePolicy> {
    let raw: Value = read_bounded_json(path, "zone policy")?;
    let policy = decode_policy(&raw, zone)?;
    let bytes = to_deterministic_cbor(&policy).context("failed to encode the typed zone policy")?;
    let digest = blake3::hash(&bytes).to_hex().to_string();
    let reference = PolicyBundlePolicyRef {
        object_id: digest.clone(),
        schema_id: ZONE_POLICY_SCHEMA.to_owned(),
        object_hash: format!("blake3-256:{digest}"),
    };
    Ok(PreparedZonePolicy {
        reference,
        objects: BTreeMap::from([(digest, serde_json::to_value(policy)?)]),
    })
}

fn new_output_path(path: &Path) -> Result<PathBuf> {
    let filename = path
        .file_name()
        .context("policy output requires a filename")?;
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let path = fs::canonicalize(parent)
        .with_context(|| {
            format!(
                "policy output directory is unavailable: {}",
                parent.display()
            )
        })?
        .join(filename);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(path),
        Ok(_) => anyhow::bail!(
            "policy preparation requires a new output file: {}",
            path.display()
        ),
        Err(error) => Err(error).context("could not inspect policy output path"),
    }
}

fn write_new_output(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("could not create new policy output {}", path.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("policy output could not be completed: {}", path.display()))
}

pub(super) fn write_prepared_bundle(
    bundle: &PolicyBundle,
    objects: &BTreeMap<String, Value>,
    bundle_path: Option<&Path>,
    objects_path: &Path,
) -> Result<()> {
    validate_package(&ActivationPackage {
        bundle: bundle.clone(),
        objects: objects.clone(),
    })?;
    let bundle_bytes = serde_json::to_vec_pretty(bundle)?;
    let objects_bytes = serde_json::to_vec_pretty(objects)?;
    ensure!(
        bundle_bytes.len() <= MAX_PACKAGE_BYTES && objects_bytes.len() <= MAX_PACKAGE_BYTES,
        "prepared policy files exceed the 1 MiB activation input limit"
    );
    // Resolve both destinations before creating either. create_new also fences
    // races and input/output aliases, including symlinks and hard links.
    let objects_path = new_output_path(objects_path)?;
    let bundle_path = bundle_path.map(new_output_path).transpose()?;
    ensure!(
        bundle_path.as_ref() != Some(&objects_path),
        "bundle and objects output paths must be different"
    );
    write_new_output(&objects_path, &objects_bytes)?;
    let output = match bundle_path {
        Some(path) => write_new_output(&path, &bundle_bytes),
        None => {
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(&bundle_bytes)
                .and_then(|()| stdout.write_all(b"\n"))
                .and_then(|()| stdout.flush())
                .context("could not write prepared policy bundle to stdout")
        }
    };
    output.with_context(|| format!(
        "objects were written to {}, but bundle output was not completed; no policy was activated",
        objects_path.display()
    ))
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use base64::Engine as _;
    use chrono::Utc;
    use clap::Parser;
    use fcp_cbor::SchemaId;
    use fcp_crypto::{Ed25519Signature, Ed25519SigningKey};
    use fcp_policy::{
        DecisionReceiptPolicy, PolicyBundleSignature, Provenance, ZoneTransportPolicy,
    };
    use fcp_prelude::{ObjectHeader, POLICY_BUNDLE_SIGNED_FIELDS};
    use serde_json::json;
    use tempfile::{NamedTempFile, TempDir};

    use super::super::{BundleCommands, BundleCreateArgs, PolicyCommands, run_bundle_create};
    use super::*;

    fn policy() -> ZonePolicyObject {
        ZonePolicyObject {
            header: ObjectHeader {
                encryption_kind: ObjectEncryptionKind::default(),
                schema: SchemaId::new("fcp.core", "ZonePolicy", Version::new(1, 0, 0)),
                zone_id: ZoneId::work(),
                created_at: 42,
                provenance: Provenance::new(ZoneId::work()),
                refs: Vec::new(),
                foreign_refs: Vec::new(),
                ttl_secs: None,
                placement: None,
            },
            zone_id: ZoneId::work(),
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

    fn package() -> ActivationPackage {
        let policy = policy();
        let digest = blake3::hash(&to_deterministic_cbor(&policy).unwrap())
            .to_hex()
            .to_string();
        let policies = vec![PolicyBundlePolicyRef {
            object_id: digest.clone(),
            schema_id: ZONE_POLICY_SCHEMA.to_owned(),
            object_hash: format!("blake3-256:{digest}"),
        }];
        let created = Utc::now();
        let hash = compute_policy_bundle_hash(
            "work-1",
            &ZoneId::work(),
            1,
            Some(created),
            None,
            &policies,
        )
        .unwrap();
        let fields: Vec<_> = POLICY_BUNDLE_SIGNED_FIELDS
            .iter()
            .map(|field| (*field).to_owned())
            .collect();
        let mut bundle = PolicyBundle::builder("work-1", ZoneId::work(), 1)
            .created_at(created)
            .bundle_hash(hash)
            .policies(policies)
            .signature(PolicyBundleSignature::new(
                "owner",
                "pending",
                fields.clone(),
            ))
            .build()
            .unwrap();
        let key = Ed25519SigningKey::from_bytes(&[7; 32]).unwrap();
        let signature = key.sign(&bundle.signing_bytes().unwrap());
        bundle.signature = PolicyBundleSignature::new(
            "owner",
            base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
            fields,
        );
        ActivationPackage {
            bundle,
            objects: BTreeMap::from([(digest, serde_json::to_value(policy).unwrap())]),
        }
    }

    fn status(package: &ActivationPackage) -> Value {
        json!({
            "zone_id": package.bundle.zone_id,
            "initialized": true,
            "usable": true,
            "bundle_id": package.bundle.bundle_id,
            "policy_seq": package.bundle.policy_seq,
            "bundle_hash": package.bundle.bundle_hash,
            "created_at": package.bundle.created_at,
            "activated_at": package.bundle.created_at,
            "revision": 1,
        })
    }

    fn empty_status() -> Value {
        json!({
            "zone_id": "z:work", "initialized": false, "usable": false,
            "bundle_id": null, "policy_seq": null, "bundle_hash": null,
            "created_at": null, "activated_at": null, "revision": 0,
        })
    }

    struct CapturedRequest {
        headers: Vec<String>,
        body: Vec<u8>,
    }

    fn one_request(
        response: Option<(u16, String, String)>,
    ) -> (String, TcpListener, JoinHandle<CapturedRequest>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = listener.try_clone().unwrap();
        let handle = thread::spawn(move || {
            let (mut socket, _) = server.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(socket.try_clone().unwrap());
            let mut headers = Vec::new();
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                headers.push(line.trim_end().to_owned());
            }
            let length = headers
                .iter()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            if let Some((status, response_body, extra_headers)) = response {
                let _ = write!(
                    socket,
                    "HTTP/1.1 {status} Test Response\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n{response_body}",
                    response_body.len()
                );
            }
            CapturedRequest { headers, body }
        });
        (endpoint, listener, handle)
    }

    fn client(endpoint: &str) -> (HostAdminClient, NamedTempFile) {
        let mut token = NamedTempFile::new().unwrap();
        writeln!(token, "owner-test-secret").unwrap();
        let mut client = owner_client_at(endpoint, Some(token.path())).unwrap();
        client.read_timeout = Duration::from_secs(2);
        (client, token)
    }

    fn assert_owner_headers(request: &CapturedRequest) {
        assert!(
            request
                .headers
                .iter()
                .any(|line| line.eq_ignore_ascii_case("authorization: Bearer owner-test-secret"))
        );
        assert!(
            request
                .headers
                .iter()
                .any(|line| line.eq_ignore_ascii_case("x-fcp-zone: z:owner"))
        );
    }

    fn assert_no_second_request(listener: &TcpListener) {
        listener.set_nonblocking(true).unwrap();
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
    }

    #[test]
    fn activation_posts_one_bound_package_with_owner_authority() {
        let package = package();
        let response = json!({"changed": true, "status": status(&package)});
        let (endpoint, listener, server) =
            one_request(Some((200, response.to_string(), String::new())));
        let (client, _token) = client(&endpoint);
        let receipt = activate_package(&client, &package).unwrap();
        assert!(receipt.changed);
        assert_eq!(
            receipt.status.bundle_hash.as_deref(),
            Some(package.bundle.bundle_hash.as_str())
        );
        let request = server.join().unwrap();
        assert_eq!(
            request.headers[0],
            "POST /rpc/admin/policies/apply HTTP/1.1"
        );
        assert_owner_headers(&request);
        assert_eq!(
            serde_json::from_slice::<Value>(&request.body).unwrap(),
            serde_json::to_value(&package).unwrap()
        );
        assert_no_second_request(&listener);
    }

    #[test]
    fn active_reads_the_exact_encoded_zone_and_accepts_explicit_uninitialized_state() {
        let (endpoint, listener, server) =
            one_request(Some((200, empty_status().to_string(), String::new())));
        let (client, _token) = client(&endpoint);
        let status = query_active(&client, &ZoneId::work()).unwrap();
        assert!(!status.initialized);
        let request = server.join().unwrap();
        assert_eq!(
            request.headers[0],
            "GET /rpc/admin/policies/z%3Awork HTTP/1.1"
        );
        assert!(request.body.is_empty());
        assert_owner_headers(&request);
        assert_no_second_request(&listener);
    }

    #[test]
    fn activation_rejects_an_unrelated_or_incomplete_success_receipt() {
        let package = package();
        for (field, value) in [
            ("zone_id", json!("z:private")),
            ("bundle_id", json!("different-bundle")),
            (
                "bundle_hash",
                json!(format!("blake3-256:{}", "a".repeat(64))),
            ),
            ("policy_seq", json!(2)),
            ("revision", json!(0)),
            ("created_at", Value::Null),
            ("activated_at", Value::Null),
            ("initialized", json!(false)),
            ("usable", json!(false)),
        ] {
            let mut status = status(&package);
            status[field] = value;
            let response = json!({"changed": true, "status": status});
            let (endpoint, listener, server) =
                one_request(Some((200, response.to_string(), String::new())));
            let (client, _token) = client(&endpoint);
            assert!(activate_package(&client, &package).is_err(), "{field}");
            server.join().unwrap();
            assert_no_second_request(&listener);
        }
    }

    #[test]
    fn redirects_refusals_and_lost_responses_never_replay_activation() {
        let package = package();
        let redirect = TcpListener::bind("127.0.0.1:0").unwrap();
        let location = format!(
            "Location: http://{}/unexpected\r\n",
            redirect.local_addr().unwrap()
        );
        for response in [
            Some((302, "{}".to_owned(), location)),
            Some((503, "private-upstream-diagnostic".to_owned(), String::new())),
            None,
        ] {
            let (endpoint, listener, server) = one_request(response);
            let (client, _token) = client(&endpoint);
            let error = activate_package(&client, &package).unwrap_err();
            let diagnostic = format!("{error:#}");
            assert!(!diagnostic.contains("owner-test-secret"));
            assert!(!diagnostic.contains("private-upstream-diagnostic"));
            assert!(diagnostic.contains("inspect `fwc policy bundle active`"));
            assert_owner_headers(&server.join().unwrap());
            assert_no_second_request(&listener);
        }
        assert_no_second_request(&redirect);
    }

    #[test]
    fn bounded_status_reads_reject_oversized_or_wrong_zone_observations() {
        let mut wrong_zone = empty_status();
        wrong_zone["zone_id"] = json!("z:private");
        for body in [
            wrong_zone.to_string(),
            " ".repeat(MAX_STATUS_BYTES as usize + 1),
        ] {
            let (endpoint, listener, server) = one_request(Some((200, body, String::new())));
            let (client, _token) = client(&endpoint);
            assert!(query_active(&client, &ZoneId::work()).is_err());
            server.join().unwrap();
            assert_no_second_request(&listener);
        }
        let mut inconsistent = empty_status();
        inconsistent["revision"] = json!(1);
        let inconsistent: ActivePolicy = serde_json::from_value(inconsistent).unwrap();
        assert!(validate_status(&inconsistent, &ZoneId::work()).is_err());
    }

    #[test]
    fn active_reports_expired_policy_without_claiming_it_is_usable() {
        let package = package();
        let mut expired = status(&package);
        expired["usable"] = json!(false);
        let (endpoint, listener, server) =
            one_request(Some((200, expired.to_string(), String::new())));
        let (client, _token) = client(&endpoint);
        let status = query_active(&client, &ZoneId::work()).unwrap();
        assert!(status.initialized);
        assert!(!status.usable);
        server.join().unwrap();
        assert_no_second_request(&listener);

        let mut inconsistent = empty_status();
        inconsistent["usable"] = json!(true);
        let inconsistent: ActivePolicy = serde_json::from_value(inconsistent).unwrap();
        assert!(validate_status(&inconsistent, &ZoneId::work()).is_err());
    }

    #[test]
    fn confidential_transport_is_checked_before_opening_credentials() {
        let error = owner_client_at(
            "http://example.invalid",
            Some(Path::new("/missing/owner-token")),
        )
        .unwrap_err();
        assert!(error.to_string().contains("requires HTTPS"));
        assert!(!error.to_string().contains("owner-token"));
    }

    #[test]
    fn input_and_complete_package_limits_precede_network_mutation() {
        let directory = TempDir::new().unwrap();
        let oversized = directory.path().join("oversized.json");
        File::create(&oversized)
            .unwrap()
            .set_len(MAX_PACKAGE_BYTES as u64 + 1)
            .unwrap();
        assert!(read_bounded_json::<Value>(&oversized, "policy objects").is_err());

        let mut invalid = package();
        let id = invalid.bundle.policies[0].object_id.clone();
        invalid.objects.get_mut(&id).unwrap()["connector_deny"] = json!([{"pattern": "*"}]);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (client, _token) = client(&format!("http://{}", listener.local_addr().unwrap()));
        assert!(activate_package(&client, &invalid).is_err());
        assert_no_second_request(&listener);

        // The complete wire package is bounded independently of either input.
        let mut oversized_package = package();
        oversized_package.bundle.signature.signature = "x".repeat(MAX_PACKAGE_BYTES);
        assert!(
            validate_package(&oversized_package)
                .unwrap_err()
                .to_string()
                .contains("exceeds 1 MiB")
        );
    }

    #[test]
    fn preparation_generates_signed_activation_ready_artifacts_with_typed_hashing() {
        let directory = TempDir::new().unwrap();
        let policy_path = directory.path().join("policy.json");
        let bundle_path = directory.path().join("bundle.json");
        let objects_path = directory.path().join("objects.json");
        let typed = policy();
        let mut raw = serde_json::to_value(&typed).unwrap();
        raw.as_object_mut().unwrap().remove("principal_allow");
        raw["usage_budget"] = Value::Null;
        raw["requires_posture"] = Value::Null;
        raw["header"]["ttl_secs"] = Value::Null;
        raw["header"]["placement"] = Value::Null;
        raw["header"]["encryption_kind"] = json!("plain");
        raw["header"]["provenance"]["elevation_token"] = Value::Null;
        fs::write(&policy_path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
        let args = BundleCreateArgs {
            bundle_id: "work-1".to_owned(),
            zone: "z:work".to_owned(),
            policy_seq: 1,
            policies: None,
            zone_policy: Some(policy_path),
            objects_out: Some(objects_path.clone()),
            previous_bundle: None,
            created_at: Some("2026-06-01T00:00:00Z".to_owned()),
            key_id: "owner".to_owned(),
            signing_key_hex: Some("07".repeat(32)),
            signing_key_file: None,
            out: Some(bundle_path.clone()),
        };
        run_bundle_create(&args).unwrap();
        let package = load_package(&bundle_path, &objects_path).unwrap();
        let expected = blake3::hash(&to_deterministic_cbor(&typed).unwrap())
            .to_hex()
            .to_string();
        assert_eq!(
            package.bundle.policies[0].object_hash,
            format!("blake3-256:{expected}")
        );
        assert_eq!(package.bundle.policies[0].object_id, expected);
        assert_eq!(package.bundle.policies[0].schema_id, ZONE_POLICY_SCHEMA);
        assert_ne!(
            to_deterministic_cbor(&typed).unwrap(),
            to_deterministic_cbor(&raw).unwrap()
        );
        let key = Ed25519SigningKey::from_bytes(&[7; 32]).unwrap();
        let signature = base64::engine::general_purpose::STANDARD
            .decode(&package.bundle.signature.signature)
            .unwrap();
        key.verifying_key()
            .verify(
                &package.bundle.signing_bytes().unwrap(),
                &Ed25519Signature::try_from_slice(&signature).unwrap(),
            )
            .unwrap();
    }

    #[test]
    fn preparation_and_activation_reject_unknown_constraints_before_signing_or_sending() {
        let directory = TempDir::new().unwrap();
        let policy_path = directory.path().join("policy.json");
        let base = serde_json::to_value(policy()).unwrap();
        let mut root_typo = base.clone();
        root_typo["capabilty_deny"] = json!([{"pattern": "*"}]);
        let mut nested_typo = base.clone();
        nested_typo["transport_policy"]["allow_lna"] = json!(false);
        let mut array_typo = base.clone();
        array_typo["principal_deny"] = json!([{"pattern": "*", "principal": "extra"}]);
        let mut path_alias = base;
        path_alias["header/ttl_secs"] = Value::Null;
        for raw in [root_typo, nested_typo, array_typo, path_alias] {
            fs::write(&policy_path, serde_json::to_vec(&raw).unwrap()).unwrap();
            let error = prepare_zone_policy(&policy_path, &ZoneId::work())
                .err()
                .expect("unsupported constraints must not be signed");
            assert!(error.to_string().contains("unsupported fields"));

            let mut package = package();
            let id = package.bundle.policies[0].object_id.clone();
            package.objects.insert(id, raw);
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let (client, _token) = client(&format!("http://{}", listener.local_addr().unwrap()));
            assert!(activate_package(&client, &package).is_err());
            assert_no_second_request(&listener);
        }
    }

    #[test]
    fn preparation_refuses_output_aliases_and_existing_artifacts_before_writing() {
        let directory = TempDir::new().unwrap();
        let package = package();
        let target = directory.path().join("artifact.json");
        fs::create_dir(directory.path().join("nested")).unwrap();
        let alias = directory.path().join("nested/../artifact.json");
        assert!(
            write_prepared_bundle(&package.bundle, &package.objects, Some(&alias), &target)
                .is_err()
        );
        assert!(!target.exists());

        fs::write(&target, b"preserved input").unwrap();
        let objects = directory.path().join("objects.json");
        assert!(
            write_prepared_bundle(&package.bundle, &package.objects, Some(&target), &objects)
                .is_err()
        );
        assert!(!objects.exists());
        assert_eq!(fs::read(&target).unwrap(), b"preserved input");

        let inaccessible = directory.path().join("missing/bundle.json");
        assert!(
            write_prepared_bundle(
                &package.bundle,
                &package.objects,
                Some(&inaccessible),
                &objects
            )
            .is_err()
        );
        assert!(!objects.exists());
    }

    fn parse_create(extra: &[&str]) -> std::result::Result<crate::Cli, clap::Error> {
        let mut argv = vec![
            "fwc",
            "policy",
            "bundle",
            "create",
            "--bundle-id",
            "work-1",
            "--zone",
            "z:work",
            "--policy-seq",
            "1",
            "--key-id",
            "owner",
        ];
        argv.extend_from_slice(extra);
        crate::Cli::try_parse_from(argv)
    }

    fn parsed_bundle(cli: &crate::Cli) -> &BundleCommands {
        let crate::Commands::Policy(policy) = &cli.command else {
            panic!("expected policy command");
        };
        let PolicyCommands::Bundle(bundle) = &policy.command else {
            panic!("expected policy bundle command");
        };
        &bundle.command
    }

    #[test]
    fn cli_requires_complete_preparation_inputs_and_preserves_reference_workflow() {
        for extra in [
            vec![],
            vec!["--zone-policy", "policy.json"],
            vec!["--objects-out", "objects.json"],
            vec!["--policies", "refs.json", "--objects-out", "objects.json"],
            vec![
                "--policies",
                "refs.json",
                "--zone-policy",
                "policy.json",
                "--objects-out",
                "objects.json",
            ],
        ] {
            assert!(parse_create(&extra).is_err(), "{extra:?}");
        }

        let references = parse_create(&["--policies", "refs.json"]).unwrap();
        assert!(matches!(
            parsed_bundle(&references),
            BundleCommands::Create(args)
                if args.policies.as_deref() == Some(Path::new("refs.json"))
                    && args.zone_policy.is_none()
                    && args.objects_out.is_none()
        ));

        let prepared = parse_create(&[
            "--zone-policy",
            "policy.json",
            "--objects-out",
            "objects.json",
        ])
        .unwrap();
        assert!(matches!(
            parsed_bundle(&prepared),
            BundleCommands::Create(args)
                if args.policies.is_none()
                    && args.zone_policy.as_deref() == Some(Path::new("policy.json"))
                    && args.objects_out.as_deref() == Some(Path::new("objects.json"))
        ));
    }

    #[test]
    fn cli_activation_and_inspection_accept_the_global_host_without_signing_authority() {
        let activate = crate::Cli::try_parse_from([
            "fwc",
            "policy",
            "bundle",
            "activate",
            "--bundle",
            "bundle.json",
            "--objects",
            "objects.json",
            "--host",
            "https://host.example",
            "--admin-token-file",
            "owner-token",
        ])
        .unwrap();
        assert_eq!(activate.host.as_deref(), Some("https://host.example"));
        assert!(matches!(
            parsed_bundle(&activate),
            BundleCommands::Activate(args)
                if args.bundle.as_path() == Path::new("bundle.json")
                    && args.objects.as_path() == Path::new("objects.json")
                    && args.admin_token_file.as_deref() == Some(Path::new("owner-token"))
        ));

        let active = crate::Cli::try_parse_from([
            "fwc",
            "--host",
            "http://127.0.0.1:9000",
            "policy",
            "bundle",
            "active",
            "--zone",
            "z:work",
        ])
        .unwrap();
        assert_eq!(active.host.as_deref(), Some("http://127.0.0.1:9000"));
        assert!(matches!(
            parsed_bundle(&active),
            BundleCommands::Active(args)
                if args.zone == "z:work" && args.admin_token_file.is_none()
        ));

        assert!(
            crate::Cli::try_parse_from([
                "fwc",
                "policy",
                "bundle",
                "activate",
                "--bundle",
                "bundle.json",
            ])
            .is_err()
        );
        assert!(
            crate::Cli::try_parse_from([
                "fwc",
                "policy",
                "bundle",
                "activate",
                "--bundle",
                "bundle.json",
                "--objects",
                "objects.json",
                "--signing-key-hex",
                "07",
            ])
            .is_err()
        );
        assert!(crate::Cli::try_parse_from(["fwc", "policy", "bundle", "active"]).is_err());
    }

    #[test]
    fn preparation_without_created_at_produces_a_usable_signed_timestamp() {
        let directory = TempDir::new().unwrap();
        let policy_path = directory.path().join("policy.json");
        let bundle_path = directory.path().join("bundle.json");
        let objects_path = directory.path().join("objects.json");
        fs::write(&policy_path, serde_json::to_vec(&policy()).unwrap()).unwrap();
        let args = BundleCreateArgs {
            bundle_id: "work-default-time".to_owned(),
            zone: "z:work".to_owned(),
            policy_seq: 1,
            policies: None,
            zone_policy: Some(policy_path),
            objects_out: Some(objects_path.clone()),
            previous_bundle: None,
            created_at: None,
            key_id: "owner".to_owned(),
            signing_key_hex: Some("07".repeat(32)),
            signing_key_file: None,
            out: Some(bundle_path.clone()),
        };
        run_bundle_create(&args).unwrap();
        let package = load_package(&bundle_path, &objects_path).unwrap();
        assert!(package.bundle.created_at.is_some());
    }
}
