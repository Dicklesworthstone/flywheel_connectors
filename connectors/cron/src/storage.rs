//! Exclusive local SQLite storage for the work-zone cron catalog.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fcp_prelude::{FcpError, FcpResult};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::de::DeserializeOwned;

use crate::types::{Execution, Schedule, validate_cron_expression};

const APPLICATION_ID: i64 = 0x4643_524e;
const VERSION: i64 = 1;
const MAX_RECORD_BYTES: usize = 256 * 1024;
const MAX_CATALOG_COST: usize = 32 * 1024 * 1024;
const MAX_SCHEDULES: usize = 100_000;
const MAX_EXECUTIONS: usize = 1_000_000;

const META: &str = "CREATE TABLE cron_meta (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    revision INTEGER NOT NULL CHECK(revision>=0),
    lease BLOB CHECK(lease IS NULL OR length(lease)=8)
) STRICT";
const SCHEDULES: &str = "CREATE TABLE cron_schedules (
    ordinal INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, name TEXT NOT NULL UNIQUE,
    cost INTEGER NOT NULL CHECK(cost BETWEEN 1 AND 33554432),
    record BLOB NOT NULL CHECK(length(record) BETWEEN 1 AND 262144)
) STRICT";
const EXECUTIONS: &str = "CREATE TABLE cron_executions (
    ordinal INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE,
    cost INTEGER NOT NULL CHECK(cost BETWEEN 1 AND 33554432),
    record BLOB NOT NULL CHECK(length(record) BETWEEN 1 AND 262144)
) STRICT";

#[derive(Default)]
pub(crate) struct CatalogSnapshot {
    pub(crate) schedules: Vec<Schedule>,
    pub(crate) executions: VecDeque<Execution>,
    pub(crate) lease_seq: Option<u64>,
}

pub(crate) enum StoreEdit<'a> {
    None,
    Create(&'a Schedule),
    Delete(&'a str),
    Trigger(&'a Execution),
}

pub(crate) struct SqliteStore {
    connection: Connection,
    path: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
    revision: i64,
    lease_seq: Option<u64>,
    execution_count: usize,
    catalog_cost: usize,
    fenced: bool,
}

fn storage_error(message: &'static str) -> FcpError {
    FcpError::Internal { message: message.to_owned() }
}

fn invalid_database() -> FcpError {
    storage_error("Cron database format or contents are invalid")
}

fn db_error(_: rusqlite::Error) -> FcpError {
    storage_error("Cron database operation failed; verify storage health and writer ownership")
}

fn regular_file(path: &Path) -> FcpResult<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(storage_error("Cron database and journal must be regular files"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
                    return Err(storage_error("Cron database and journal must be private, singly linked files"));
                }
            }
            Ok(Some(meta))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(storage_error("Cannot inspect cron storage files")),
    }
}

fn check_sidecars(path: &Path) -> FcpResult<()> {
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        if regular_file(Path::new(&sidecar))?.is_some() && suffix != "-journal" {
            return Err(storage_error("Cron database requires rollback-journal storage"));
        }
    }
    Ok(())
}

impl SqliteStore {
    pub(crate) fn open(path: &Path) -> FcpResult<(Self, CatalogSnapshot)> {
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(storage_error("Cron database requires an absolute file path"));
        }
        let parent = path.parent().ok_or_else(invalid_database)?;
        let dir = fs::symlink_metadata(parent)
            .map_err(|_| storage_error("Cron state directory must already exist"))?;
        if !dir.is_dir() {
            return Err(storage_error("Cron state directory is not a directory"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if dir.mode() & 0o022 != 0 {
                return Err(storage_error("Cron state directory must not grant group or public write access"));
            }
        }
        check_sidecars(path)?;
        let created = if regular_file(path)?.is_none() {
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(path) {
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
                Err(_) => return Err(storage_error("Cannot create private cron database")),
            }
        } else { false };
        let meta = regular_file(path)?.ok_or_else(invalid_database)?;
        if !created && meta.len() == 0 {
            return Err(storage_error("Existing cron database is empty; restore its prior state before reopening"));
        }
        let database_path = fs::canonicalize(parent)
            .map_err(|_| storage_error("Cannot resolve cron state directory"))?
            .join(path.file_name().ok_or_else(invalid_database)?);
        let mut db = Connection::open_with_flags(&database_path, OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW)
            .map_err(db_error)?;
        db.busy_timeout(Duration::ZERO).map_err(db_error)?;
        db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 1024 * 1024).map_err(db_error)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA locking_mode=EXCLUSIVE; PRAGMA synchronous=EXTRA;")
            .map_err(db_error)?;
        // A committed exclusive transaction keeps this connection's SQLite
        // writer lock until close. The lock follows the database inode.
        let tx = db.transaction_with_behavior(TransactionBehavior::Exclusive).map_err(db_error)?;
        let journal: String = tx.query_row("PRAGMA journal_mode", [], |r| r.get(0)).map_err(db_error)?;
        if journal != "delete" {
            return Err(storage_error("Cron database requires DELETE journal mode"));
        }
        let app: i64 = tx.query_row("PRAGMA application_id", [], |r| r.get(0)).map_err(db_error)?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(db_error)?;
        let schema_size: i64 = tx.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0)).map_err(db_error)?;
        if created && app == 0 && version == 0 && schema_size == 0 && meta.len() == 0 {
            for ddl in [META, SCHEDULES, EXECUTIONS] {
                tx.execute_batch(ddl).map_err(db_error)?;
            }
            tx.pragma_update(None, "application_id", APPLICATION_ID).map_err(db_error)?;
            tx.pragma_update(None, "user_version", VERSION).map_err(db_error)?;
            tx.execute("INSERT INTO cron_meta VALUES(1, 0, NULL)", []).map_err(db_error)?;
        } else {
            if app != APPLICATION_ID || version != VERSION {
                return Err(invalid_database());
            }
            // Verify the format before allowing any application writes. This
            // also rules out unexpected triggers, views or explicit indexes.
            let mut stmt = tx.prepare("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name").map_err(db_error)?;
            let mut rows = stmt.query([]).map_err(db_error)?;
            for ddl in [EXECUTIONS, META, SCHEDULES] {
                let row = rows.next().map_err(db_error)?.ok_or_else(invalid_database)?;
                if row.get_ref(0).map_err(db_error)?.as_str().ok() != Some(ddl) {
                    return Err(invalid_database());
                }
            }
            if rows.next().map_err(db_error)?.is_some() {
                return Err(invalid_database());
            }
        }
        // The entire index must fit in memory after restart. Bound the database
        // before scanning records and apply the same ceiling to future growth.
        let page_size: i64 = tx.query_row("PRAGMA page_size", [], |r| r.get(0)).map_err(db_error)?;
        if !(512..=65_536).contains(&page_size) {
            return Err(invalid_database());
        }
        let max_pages = 512 * 1024 * 1024 / page_size;
        let actual_limit: i64 = tx.query_row(&format!("PRAGMA max_page_count={max_pages}"), [], |r| r.get(0)).map_err(db_error)?;
        if actual_limit > max_pages {
            return Err(storage_error("Cron database exceeds the 512 MiB recovery limit"));
        }
        let (revision, lease): (i64, Option<Vec<u8>>) = tx.query_row(
            "SELECT revision, lease FROM cron_meta WHERE singleton=1", [], |r| Ok((r.get(0)?, r.get(1)?))
        ).map_err(db_error)?;
        let lease_seq = lease.map(|b| <[u8; 8]>::try_from(b).map(u64::from_be_bytes).map_err(|_| invalid_database())).transpose()?;
        let (snapshot, catalog_cost) = load_catalog(&tx, lease_seq)?;
        tx.commit().map_err(db_error)?;
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        let store = Self {
            connection: db, path: path.to_owned(),
            #[cfg(unix)]
            identity,
            revision, lease_seq, execution_count: snapshot.executions.len(), catalog_cost, fenced: false,
        };
        store.check_ready()?;
        Ok((store, snapshot))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn check_ready(&self) -> FcpResult<()> {
        if self.fenced {
            return Err(storage_error("Cron storage requires reopening after a failed transaction"));
        }
        let meta = regular_file(&self.path)?.ok_or_else(invalid_database)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (meta.dev(), meta.ino()) != self.identity {
                return Err(storage_error("Cron database was replaced; reopen the catalog"));
            }
        }
        #[cfg(not(unix))]
        let _ = meta;
        check_sidecars(&self.path)
    }

    pub(crate) fn commit(
        &mut self, lease_seq: Option<u64>, edit: StoreEdit<'_>, max_executions: usize,
    ) -> FcpResult<()> {
        let result = self.commit_inner(lease_seq, edit, max_executions);
        if result.is_err() {
            self.fenced = true;
        }
        result
    }

    fn commit_inner(
        &mut self, lease_seq: Option<u64>, edit: StoreEdit<'_>, max_executions: usize,
    ) -> FcpResult<()> {
        self.check_ready()?;
        if lease_seq < self.lease_seq || !(1..=MAX_EXECUTIONS).contains(&max_executions) {
            return Err(storage_error("Cron storage refused a stale fence or invalid history bound"));
        }
        let new_count = self.execution_count + usize::from(matches!(edit, StoreEdit::Trigger(_)));
        let prune = new_count.saturating_sub(max_executions);
        if lease_seq == self.lease_seq && matches!(edit, StoreEdit::None) && prune == 0 {
            return Ok(());
        }
        let revision = self.revision.checked_add(1).ok_or_else(invalid_database)?;
        let record = match edit {
            StoreEdit::Create(schedule) => Some(encode(schedule)?),
            StoreEdit::Trigger(execution) => Some(encode(execution)?),
            _ => None,
        };
        let added_cost = record.as_deref().map_or(0, record_cost);
        let deleted_cost = if let StoreEdit::Delete(id) = edit {
            self.connection.query_row("SELECT cost FROM cron_schedules WHERE id=?1", [id], |r| r.get::<_, usize>(0)).map_err(db_error)?
        } else { 0 };
        let pruned_cost = if prune == 0 { 0 } else {
            self.connection.query_row("SELECT coalesce(sum(cost),0) FROM (SELECT cost FROM cron_executions ORDER BY ordinal LIMIT ?1)",
                [i64::try_from(prune).map_err(|_| invalid_database())?], |r| r.get::<_, usize>(0)).map_err(db_error)?
        };
        let catalog_cost = self.catalog_cost.checked_sub(deleted_cost)
            .and_then(|n| n.checked_sub(pruned_cost))
            .and_then(|n| n.checked_add(added_cost)).ok_or_else(invalid_database)?;
        if catalog_cost > MAX_CATALOG_COST {
            return Err(capacity_error());
        }

        // After a storage error the caller must reopen and recover SQLite's
        // committed state before dispatching another operation.
        self.fenced = true;
        let tx = self.connection.transaction_with_behavior(TransactionBehavior::Exclusive).map_err(db_error)?;
        match edit {
            StoreEdit::Create(s) => {
                tx.execute("INSERT INTO cron_schedules(id,name,cost,record) VALUES(?1,?2,?3,?4)",
                    params![s.id, s.name, added_cost, record]).map_err(db_error)?;
            }
            StoreEdit::Delete(id) => {
                if tx.execute("DELETE FROM cron_schedules WHERE id=?1", [id]).map_err(db_error)? != 1 {
                    return Err(invalid_database());
                }
            }
            StoreEdit::Trigger(e) => {
                if tx.execute("INSERT INTO cron_executions(id,cost,record) SELECT ?1,?2,?3 WHERE EXISTS(SELECT 1 FROM cron_schedules WHERE id=?4)",
                    params![e.id, added_cost, record, e.schedule_id]).map_err(db_error)? != 1 {
                    return Err(invalid_database());
                }
            }
            StoreEdit::None => {}
        }
        if prune > 0 {
            let limit = i64::try_from(prune).map_err(|_| invalid_database())?;
            if tx.execute("DELETE FROM cron_executions WHERE ordinal IN (SELECT ordinal FROM cron_executions ORDER BY ordinal LIMIT ?1)", [limit])
                .map_err(db_error)? != prune {
                return Err(invalid_database());
            }
        }
        let lease = lease_seq.map(u64::to_be_bytes);
        if tx.execute("UPDATE cron_meta SET revision=?1, lease=?2 WHERE singleton=1 AND revision=?3",
            params![revision, lease.as_ref().map(|bytes| bytes.as_slice()), self.revision]).map_err(db_error)? != 1 {
            return Err(invalid_database());
        }
        tx.commit().map_err(|_| FcpError::External {
            service: "cron".into(),
            message: "Commit outcome is unknown; reopen the database and inspect the catalog before retrying".into(),
            status_code: None,
            retryable: false,
            retry_after: None,
        })?;
        self.revision = revision;
        self.lease_seq = lease_seq;
        self.execution_count = new_count - prune;
        self.catalog_cost = catalog_cost;
        self.fenced = false;
        Ok(())
    }
}

fn encode(value: &impl serde::Serialize) -> FcpResult<Vec<u8>> {
    struct Record(Vec<u8>);
    impl std::io::Write for Record {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > MAX_RECORD_BYTES - self.0.len() {
                return Err(std::io::Error::other("record too large"));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    let mut record = Record(Vec::new());
    serde_json::to_writer(&mut record, value).map_err(|_| capacity_error())?;
    Ok(record.0)
}

fn capacity_error() -> FcpError {
    FcpError::InvalidRequest {
        code: 1003,
        message: "Durable cron capacity exceeded (256 KiB per record, 32 MiB weighted catalog); edit not applied".into(),
    }
}

// Charge the typed row, strings, and dynamic containers in nested payloads.
// Counting the encoded record avoids allocating its JSON tree before checking
// the recovery limit. Weight is a policy unit, not measured resident memory.
fn record_cost(bytes: &[u8]) -> usize {
    let mut cost = 384 + 2 * bytes.len();
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for &byte in bytes {
        if quoted {
            if escaped { escaped = false; }
            else if byte == b'\\' { escaped = true; }
            else if byte == b'"' { quoted = false; }
        } else {
            match byte {
                b'"' => quoted = true,
                b'{' | b'[' => {
                    if depth > 0 { cost += if byte == b'{' { 1024 } else { 128 }; }
                    depth += 1;
                }
                b'}' | b']' => depth = depth.saturating_sub(1),
                b',' if depth > 1 => cost += 128,
                _ => {}
            }
        }
    }
    cost
}

fn decode<T: DeserializeOwned>(row: &rusqlite::Row<'_>, col: usize, used: &mut usize) -> FcpResult<T> {
    let bytes = row.get_ref(col).map_err(db_error)?.as_blob().map_err(|_| invalid_database())?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(invalid_database());
    }
    let cost = record_cost(bytes);
    if row.get::<_, usize>(col - 1).map_err(db_error)? != cost {
        return Err(invalid_database());
    }
    *used = used.checked_add(cost).filter(|sum| *sum <= MAX_CATALOG_COST).ok_or_else(invalid_database)?;
    serde_json::from_slice(bytes).map_err(|_| invalid_database())
}

fn load_catalog(db: &Connection, lease_seq: Option<u64>) -> FcpResult<(CatalogSnapshot, usize)> {
    let mut used = 0;
    let mut snapshot = CatalogSnapshot { lease_seq, ..Default::default() };
    let mut stmt = db.prepare("SELECT id,name,cost,record FROM cron_schedules ORDER BY ordinal").map_err(db_error)?;
    let mut rows = stmt.query([]).map_err(db_error)?;
    while let Some(row) = rows.next().map_err(db_error)? {
        if snapshot.schedules.len() >= MAX_SCHEDULES { return Err(invalid_database()); }
        let schedule: Schedule = decode(row, 3, &mut used)?;
        if row.get_ref(0).map_err(db_error)?.as_str().ok() != Some(schedule.id.as_str())
            || row.get_ref(1).map_err(db_error)?.as_str().ok() != Some(schedule.name.as_str())
            || !validate_cron_expression(&schedule.expression) {
            return Err(invalid_database());
        }
        snapshot.schedules.push(schedule);
    }
    let mut stmt = db.prepare("SELECT id,cost,record FROM cron_executions ORDER BY ordinal").map_err(db_error)?;
    let mut rows = stmt.query([]).map_err(db_error)?;
    while let Some(row) = rows.next().map_err(db_error)? {
        if snapshot.executions.len() >= MAX_EXECUTIONS { return Err(invalid_database()); }
        let execution: Execution = decode(row, 2, &mut used)?;
        if row.get_ref(0).map_err(db_error)?.as_str().ok() != Some(execution.id.as_str()) {
            return Err(invalid_database());
        }
        snapshot.executions.push_back(execution);
    }
    Ok((snapshot, used))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schedule() -> Schedule {
        Schedule {
            id: "s1".into(), name: "daily".into(), expression: "0 9 * * *".into(),
            target_operation: "example.run".into(), payload: Some(serde_json::json!({"x":1})),
            enabled: true, created_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn exclusive_owner_preserves_history_and_unsigned_fence_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cron.sqlite3");
        let (mut store, initial) = SqliteStore::open(&path).unwrap();
        assert!(initial.schedules.is_empty());
        assert!(SqliteStore::open(&path).is_err());
        let s = schedule();
        let seq = Some(u64::MAX);
        store.commit(seq, StoreEdit::Create(&s), 5).unwrap();
        for id in ["e1", "e2", "e3"] {
            let e = Execution { id: id.into(), schedule_id: s.id.clone(), triggered_at: s.created_at.clone(), status: "triggered".into() };
            store.commit(seq, StoreEdit::Trigger(&e), 2).unwrap();
        }
        assert!(store.commit(Some(1), StoreEdit::Delete(&s.id), 2).is_err());
        drop(store);
        let (mut store, restored) = SqliteStore::open(&path).unwrap();
        assert_eq!(restored.schedules, vec![s.clone()]);
        assert_eq!(restored.executions.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["e2", "e3"]);
        assert_eq!(restored.lease_seq, seq);
        store.commit(seq, StoreEdit::Delete(&s.id), 1).unwrap();
        drop(store);
        let (_, restored) = SqliteStore::open(&path).unwrap();
        assert!(restored.schedules.is_empty());
        assert_eq!(restored.executions.len(), 1);
        assert_eq!(restored.executions[0].id, "e3");
        assert_eq!(restored.lease_seq, seq);
    }

    #[test]
    fn truncated_existing_database_does_not_reset_the_fence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cron.sqlite3");
        let (mut store, _) = SqliteStore::open(&path).unwrap();
        store.commit(Some(900), StoreEdit::Create(&schedule()), 4).unwrap();
        drop(store);

        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(0).unwrap();
        file.sync_all().unwrap();
        drop(file);
        assert!(SqliteStore::open(&path).is_err());
        assert_eq!(fs::metadata(path).unwrap().len(), 0);
    }

    #[test]
    fn oversize_records_leave_durable_data_and_fence_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cron.sqlite3");
        let (mut store, _) = SqliteStore::open(&path).unwrap();
        let mut s = schedule();
        s.payload = Some(serde_json::Value::String("x".repeat(MAX_RECORD_BYTES)));
        assert!(matches!(store.commit(Some(1), StoreEdit::Create(&s), 1), Err(FcpError::InvalidRequest { .. })));
        drop(store);
        let (mut store, restored) = SqliteStore::open(&path).unwrap();
        assert!(restored.schedules.is_empty());
        assert!(restored.lease_seq.is_none());

        // Dense arrays fit the per-record limit but consume additional
        // catalog capacity as separately allocated JSON values.
        s.payload = Some(serde_json::json!(vec![0u8; 100_000]));
        for n in 0..2 {
            s.id = format!("s{n}");
            s.name = format!("task {n}");
            store.commit(Some(2), StoreEdit::Create(&s), 1).unwrap();
        }
        s.id = "over-budget".into();
        s.name = "over-budget".into();
        assert!(matches!(store.commit(Some(3), StoreEdit::Create(&s), 1), Err(FcpError::InvalidRequest { .. })));
        drop(store);
        let (_, restored) = SqliteStore::open(&path).unwrap();
        assert_eq!(restored.schedules.len(), 2);
        assert_eq!(restored.lease_seq, Some(2));
    }

    #[test]
    fn failed_transaction_cannot_advance_fence_or_publish_partial_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cron.sqlite3");
        let (mut store, _) = SqliteStore::open(&path).unwrap();
        let s = schedule();
        store.commit(Some(7), StoreEdit::Create(&s), 1).unwrap();
        assert!(store.commit(Some(8), StoreEdit::Create(&s), 1).is_err());
        assert!(store.check_ready().is_err());
        drop(store);
        let (_, restored) = SqliteStore::open(&path).unwrap();
        assert_eq!(restored.schedules, vec![s]);
        assert_eq!(restored.lease_seq, Some(7));
    }
}
