//! Each witness reads its own journal copy and retains one continuity anchor.
//! Only detached signatures cross the boundary to the checkpoint assembler.
use std::fs::{File, OpenOptions};
use std::io::Write;

use anyhow::ensure;
use fcp_audit::{ChainHead, HeadSignature};
use fcp_crypto::Ed25519SigningKey;
use fcp_host::mesh_routing::audit_evidence::valid_checkpoint_epoch;
use fcp_host::{InvokeAuditSnapshot, read_invoke_audit_snapshot};
use zeroize::Zeroizing;

use super::*;

#[derive(Args, Debug, Clone)]
struct Selection {
    /// Independently retained FCP invoke journal (FCPAUD1).
    #[arg(long)]
    journal: PathBuf,
    /// Exact zone whose most recent entry will be witnessed.
    #[arg(long)]
    zone: ZoneId,
    /// Operator-pinned epoch for this chain and signer committee.
    #[arg(long)]
    epoch: String,
    /// One independently trusted KID=PUBLIC_KEY_HEX per eligible signer.
    #[arg(long = "issuer-key", required = true)]
    keys: Vec<String>,
    /// Number of witnesses signing this head. Defaults to the entire committee.
    #[arg(long)]
    signer_count: Option<u32>,
    /// Reject a future or older tip before attesting or assembling.
    #[arg(long, default_value_t = 60)]
    max_age_seconds: u64,
}

#[derive(Args, Debug, Clone)]
pub struct AttestArgs {
    #[command(flatten)]
    selection: Selection,
    /// This witness's local Ed25519 signing key file (32 bytes encoded as hex).
    #[arg(long)]
    signing_key_file: PathBuf,
    /// Persistent local directory dedicated to this journal's continuity anchors.
    #[arg(long)]
    witness_dir: PathBuf,
    /// Atomically publish <issuer-kid>.json in this journal and zone's feed directory.
    #[arg(long)]
    publish_dir: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
pub struct AssembleArgs {
    #[command(flatten)]
    selection: Selection,
    /// Detached JSON output of one independent attest command. Repeat per signer.
    #[arg(long = "attestation", required = true)]
    attestations: Vec<PathBuf>,
}

type Keys = HashMap<String, Ed25519VerifyingKey>;

impl Selection {
    fn candidate(&self, snapshot: &InvokeAuditSnapshot, now: u64) -> Result<(ChainHead, Keys)> {
        ensure!(
            valid_checkpoint_epoch(&self.epoch),
            "invalid checkpoint epoch"
        );
        ensure!(
            (2..=64).contains(&self.keys.len()),
            "expected 2 to 64 committee keys"
        );
        let keys = parse_issuer_key_bindings(&self.keys)?;
        ensure!(keys.len() == self.keys.len(), "duplicate committee key");
        let n = u32::try_from(keys.len())?;
        let count = self.signer_count.unwrap_or(n);
        ensure!(
            (n - (n - 1) / 3..=n).contains(&count),
            "invalid quorum size"
        );
        snapshot.validate_durable_projection()?;
        let tip = snapshot
            .zone_heads()
            .find(|entry| entry.zone_id == self.zone.as_str())
            .context("no journal entries for selected zone")?;
        ensure!(
            self.max_age_seconds != 0
                && now
                    .checked_sub(tip.occurred_at)
                    .is_some_and(|age| age <= self.max_age_seconds),
            "checkpoint tip is stale or in the future"
        );
        Ok((
            ChainHead {
                zone_id: self.zone.to_string(),
                head_entry: tip.id.clone(),
                head_seq: tip.seq,
                coverage: f64::from(count) / f64::from(n),
                epoch_id: self.epoch.clone(),
                signature_count: count,
                signatures: Vec::new(),
            },
            keys,
        ))
    }
}

fn read_small(path: &Path, limit: u64) -> Result<Vec<u8>> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "expected a regular file"
    );
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        u64::try_from(bytes.len())? <= limit,
        "input exceeds byte limit"
    );
    Ok(bytes)
}

fn signing_key(path: &Path) -> Result<Ed25519SigningKey> {
    let raw = Zeroizing::new(read_small(path, 128)?);
    let mut bytes = Zeroizing::new([0_u8; 32]);
    let encoded = std::str::from_utf8(&raw).context("invalid signing key encoding")?;
    hex::decode_to_slice(encoded.trim(), &mut *bytes)
        .map_err(|_| anyhow::anyhow!("invalid signing key"))?;
    Ed25519SigningKey::from_bytes(&bytes).context("could not load signing key")
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    signer: String,
    zone: String,
    seq: u64,
    id: String,
}

// The directory must be trusted persistent storage. Keep the lock on a
// separate inode so replacing an anchor cannot admit a competing witness.
fn persist_anchor(dir: &Path, kid: &str, head: &ChainHead, entries: &[AuditEntry]) -> Result<File> {
    let name = format!("{}-{}", kid, blake3::hash(head.zone_id.as_bytes()).to_hex());
    let anchor = dir.join(format!("{name}.json"));
    let lock_path = dir.join(format!("{name}.lock"));
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)?;
    lock.try_lock().context("audit witness is busy")?;
    match fs::symlink_metadata(&anchor) {
        Ok(_) => {
            let old: Anchor = serde_json::from_slice(&read_small(&anchor, 4096)?)?;
            ensure!(
                old.signer == kid
                    && old.zone == head.zone_id
                    && old.seq <= head.head_seq
                    && entries
                        .iter()
                        .any(|e| e.zone_id == old.zone && e.seq == old.seq && e.id == old.id),
                "refusing to witness a rollback or a fork of the retained journal"
            );
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let next = Anchor {
        signer: kid.to_owned(),
        zone: head.zone_id.clone(),
        seq: head.head_seq,
        id: head.head_entry.clone(),
    };
    publish_json(dir, &anchor, &next)?;
    Ok(lock)
}

fn publish_json(dir: &Path, destination: &Path, value: &impl Serialize) -> Result<()> {
    let pending = dir.join(format!(".{}.pending", uuid::Uuid::new_v4()));
    let mut output = File::create_new(&pending)?;
    output.write_all(&serde_json::to_vec(value)?)?;
    output.sync_all()?;
    drop(output);
    fs::rename(pending, destination)?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn witness(args: &AttestArgs) -> Result<HeadSignature> {
    let snapshot = read_invoke_audit_snapshot(&args.selection.journal)?;
    let (head, keys) = args
        .selection
        .candidate(&snapshot, Utc::now().timestamp().try_into()?)?;
    let key = signing_key(&args.signing_key_file)?;
    let kid = key.key_id().to_hex();
    ensure!(
        keys.get(&kid)
            .is_some_and(|k| k.to_bytes() == key.verifying_key().to_bytes()),
        "witness is outside the pinned committee"
    );
    // Hold the continuity lock through publication. A slower writer cannot
    // replace a newer attestation after its own anchor has been superseded.
    let _lock = persist_anchor(&args.witness_dir, &kid, &head, snapshot.entries())?;
    let signature = HeadSignature {
        issuer_kid: kid,
        signature: key.sign(&head.signing_bytes()).to_bytes().to_vec(),
    };
    if let Some(dir) = &args.publish_dir {
        let path = dir.join(format!("{}.json", signature.issuer_kid));
        publish_json(dir, &path, &signature)?;
    }
    Ok(signature)
}

fn combine(mut head: ChainHead, keys: &Keys, paths: &[PathBuf]) -> Result<ChainHead> {
    ensure!(
        paths.len() == usize::try_from(head.signature_count)?,
        "wrong number of attestations"
    );
    for path in paths {
        let sig: HeadSignature = serde_json::from_slice(&read_small(path, 4096)?)?;
        ensure!(keys.contains_key(&sig.issuer_kid), "unrecognized signer");
        head.signatures.push(sig);
    }
    head.signatures
        .sort_by(|a, b| a.issuer_kid.cmp(&b.issuer_kid));
    ensure!(head.has_quorum(), "duplicate witness");
    head.verify_signatures(&|kid| keys.get(&kid.to_hex()).cloned())?;
    Ok(head)
}

pub(super) fn attest(args: &AttestArgs) -> Result<()> {
    println!("{}", serde_json::to_string(&witness(args)?)?);
    Ok(())
}

pub(super) fn assemble(args: &AssembleArgs) -> Result<()> {
    let snapshot = read_invoke_audit_snapshot(&args.selection.journal)?;
    let (head, keys) = args
        .selection
        .candidate(&snapshot, Utc::now().timestamp().try_into()?)?;
    let signed = combine(head, &keys, &args.attestations)?;
    println!("{}", serde_json::to_string(&signed)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fcp_host::{InvokeAuditChain, InvokeAuditContext, InvokePhase};

    fn record(path: &Path, actor: &str, now: u64) {
        let chain = InvokeAuditChain::open_with_journal(path).unwrap();
        chain
            .append(
                &InvokeAuditContext {
                    zone_id: "z:work".into(),
                    actor: actor.into(),
                    connector_id: "fcp.test:base:v1".into(),
                    operation: "read".into(),
                    operation_id: "req-1".into(),
                    correlation_id: None,
                    occurred_at: now,
                },
                InvokePhase::PreflightAllow,
            )
            .unwrap();
    }

    #[test]
    fn independent_witnesses_reject_substitution_and_journal_forks() {
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("journal");
        let now = u64::try_from(Utc::now().timestamp()).unwrap();
        record(&journal, "alice", now);
        let mut args = AttestArgs {
            selection: Selection {
                journal: journal.clone(),
                zone: ZoneId::work(),
                epoch: "observer-a-1".into(),
                keys: [7, 8]
                    .iter()
                    .map(|seed| {
                        let key = Ed25519SigningKey::from_bytes(&[*seed; 32]).unwrap();
                        format!(
                            "{}={}",
                            key.key_id().to_hex(),
                            hex::encode(key.verifying_key().to_bytes())
                        )
                    })
                    .collect(),
                signer_count: None,
                max_age_seconds: 60,
            },
            signing_key_file: dir.path().join("witness.key"),
            witness_dir: dir.path().to_owned(),
            publish_dir: Some(dir.path().join("published")),
        };
        fs::create_dir(args.publish_dir.as_ref().unwrap()).unwrap();

        // A hash-valid but unrecoverable first record must never pin an anchor.
        let original = fs::read(&journal).unwrap();
        let mut entry = read_invoke_audit_snapshot(&journal)
            .unwrap()
            .into_entries()
            .remove(0);
        entry.actor = "different-actor".into();
        entry.id = entry.computed_id().unwrap();
        let payload = serde_json::to_vec(&entry).unwrap();
        let mut forged = b"FCPAUD1\n".to_vec();
        forged.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
        forged.extend_from_slice(&payload);
        fs::write(&journal, forged).unwrap();
        fs::write(&args.signing_key_file, hex::encode([7_u8; 32])).unwrap();
        assert!(
            witness(&args)
                .unwrap_err()
                .to_string()
                .contains("projection")
        );
        assert_eq!(
            fs::read_dir(args.publish_dir.as_ref().unwrap())
                .unwrap()
                .count(),
            0
        );
        fs::write(&journal, original).unwrap();

        let mut parts = Vec::new();
        for seed in [7_u8, 8] {
            fs::write(&args.signing_key_file, hex::encode([seed; 32])).unwrap();
            let part = witness(&args).unwrap();
            let path = args
                .publish_dir
                .as_ref()
                .unwrap()
                .join(format!("{}.json", part.issuer_kid));
            assert_eq!(fs::read(&path).unwrap(), serde_json::to_vec(&part).unwrap());
            let _ = witness(&args).unwrap();
            assert_eq!(fs::read(&path).unwrap(), serde_json::to_vec(&part).unwrap());
            parts.push(path);
        }
        let snapshot = read_invoke_audit_snapshot(&journal).unwrap();
        let (mut head, keys) = args.selection.candidate(&snapshot, now).unwrap();
        assert!(args.selection.candidate(&snapshot, now - 1).is_err());
        assert!(args.selection.candidate(&snapshot, now + 61).is_err());
        assert!(combine(head.clone(), &keys, &parts).unwrap().has_quorum());
        assert!(combine(head.clone(), &keys, &[parts[0].clone(), parts[0].clone()]).is_err());
        head.epoch_id.push('x');
        assert!(combine(head, &keys, &parts).is_err());

        args.selection.journal = dir.path().join("fork");
        record(&args.selection.journal, "bob", now);
        assert!(witness(&args).unwrap_err().to_string().contains("fork"));
        args.selection.journal = journal.clone();
        record(&journal, "carol", now + 1);
        let current = read_invoke_audit_snapshot(&journal).unwrap();
        let (newer, keys) = args.selection.candidate(&current, now + 1).unwrap();
        assert!(combine(newer, &keys, &parts).is_err());
    }
}
