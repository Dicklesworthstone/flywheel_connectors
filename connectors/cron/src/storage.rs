//! Exclusive local SQLite storage for the work-zone cron catalog.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fcp_prelude::{FcpError, FcpResult};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::types::{Execution, Schedule, validate_cron_expression};

const APPLICATION_ID: i64 = 0x4643_524e;
const VERSION: i64 = 2;
const PREVIOUS_VERSION: i64 = 1;
const CATALOG_SCOPE: &str = "fcp.cron/z:work";
const MAX_RECORD_BYTES: usize = 256 * 1024;
const MAX_CATALOG_COST: usize = 32 * 1024 * 1024;
const MAX_SCHEDULES: usize = 100_000;
const MAX_EXECUTIONS: usize = 1_000_000;

const META: &str = "CREATE TABLE cron_meta (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    revision INTEGER NOT NULL CHECK(revision>=0),
    lease BLOB CHECK(lease IS NULL OR length(lease)=8)
) STRICT";
const IDENTITY: &str = "CREATE TABLE cron_identity (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    catalog_id BLOB NOT NULL CHECK(length(catalog_id)=16),
    scope TEXT NOT NULL CHECK(scope='fcp.cron/z:work')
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

/// A bounded commitment to one exact, durably synchronized local catalog.
///
/// Record contents remain in SQLite. The independent host checkpoint binds
/// this value to a deployment and custody identity; it is not a standalone
/// signature, an execution lease, or a mesh replication artifact.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogCheckpoint {
    pub(crate) catalog_id: String,
    pub(crate) revision: u64,
    pub(crate) lease_seq: Option<u64>,
    pub(crate) schedules: u64,
    pub(crate) executions: u64,
    pub(crate) digest_sha256: String,
}

pub(crate) enum StoreEdit<'a> {
    None,
    Create(&'a Schedule),
    Update(&'a Schedule),
    Delete(&'a str),
    Trigger(&'a Execution),
}

pub(crate) struct SqliteStore {
    connection: Connection,
    #[cfg(unix)]
    directory: fs::File,
    path: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
    catalog_id: [u8; 16],
    revision: i64,
    lease_seq: Option<u64>,
    schedule_count: usize,
    execution_count: usize,
    catalog_cost: usize,
    fenced: bool,
}

fn storage_error(message: &'static str) -> FcpError {
    FcpError::Internal {
        message: message.to_owned(),
    }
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
                return Err(storage_error(
                    "Cron database and journal must be regular files",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
                    return Err(storage_error(
                        "Cron database and journal must be private, singly linked files",
                    ));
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
            return Err(storage_error(
                "Cron database requires rollback-journal storage",
            ));
        }
    }
    Ok(())
}

fn validate_schema(db: &Connection, has_identity: bool) -> FcpResult<()> {
    let expected: &[&str] = if has_identity {
        &[EXECUTIONS, IDENTITY, META, SCHEDULES]
    } else {
        &[EXECUTIONS, META, SCHEDULES]
    };
    let mut stmt = db
        .prepare("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name")
        .map_err(db_error)?;
    let mut rows = stmt.query([]).map_err(db_error)?;
    for ddl in expected {
        let row = rows
            .next()
            .map_err(db_error)?
            .ok_or_else(invalid_database)?;
        if row.get_ref(0).map_err(db_error)?.as_str().ok() != Some(*ddl) {
            return Err(invalid_database());
        }
    }
    if rows.next().map_err(db_error)?.is_some() {
        return Err(invalid_database());
    }
    Ok(())
}

fn initialize_identity(db: &Connection) -> FcpResult<()> {
    db.execute_batch(IDENTITY).map_err(db_error)?;
    let catalog_id = Uuid::new_v4();
    db.execute(
        "INSERT INTO cron_identity VALUES(1, ?1, ?2)",
        params![catalog_id.as_bytes().as_slice(), CATALOG_SCOPE],
    )
    .map_err(db_error)?;
    Ok(())
}

fn read_identity(db: &Connection) -> FcpResult<[u8; 16]> {
    let mut stmt = db
        .prepare("SELECT singleton, catalog_id, scope FROM cron_identity")
        .map_err(db_error)?;
    let mut rows = stmt.query([]).map_err(db_error)?;
    let row = rows
        .next()
        .map_err(db_error)?
        .ok_or_else(invalid_database)?;
    let bytes = row
        .get_ref(1)
        .map_err(db_error)?
        .as_blob()
        .map_err(|_| invalid_database())?;
    let catalog_id: [u8; 16] = bytes.try_into().map_err(|_| invalid_database())?;
    if row.get::<_, i64>(0).map_err(db_error)? != 1
        || catalog_id[6] & 0xf0 != 0x40
        || catalog_id[8] & 0xc0 != 0x80
        || row.get_ref(2).map_err(db_error)?.as_str().ok() != Some(CATALOG_SCOPE)
        || rows.next().map_err(db_error)?.is_some()
    {
        return Err(invalid_database());
    }
    Ok(catalog_id)
}

fn read_metadata(db: &Connection) -> FcpResult<(i64, Option<u64>)> {
    let mut stmt = db
        .prepare("SELECT singleton, revision, lease FROM cron_meta")
        .map_err(db_error)?;
    let mut rows = stmt.query([]).map_err(db_error)?;
    let row = rows
        .next()
        .map_err(db_error)?
        .ok_or_else(invalid_database)?;
    let revision: i64 = row.get(1).map_err(db_error)?;
    let lease_seq = match row.get_ref(2).map_err(db_error)? {
        rusqlite::types::ValueRef::Null => None,
        rusqlite::types::ValueRef::Blob(bytes) => Some(u64::from_be_bytes(
            bytes.try_into().map_err(|_| invalid_database())?,
        )),
        _ => return Err(invalid_database()),
    };
    if row.get::<_, i64>(0).map_err(db_error)? != 1
        || revision < 0
        || rows.next().map_err(db_error)?.is_some()
    {
        return Err(invalid_database());
    }
    Ok((revision, lease_seq))
}

fn hash_field(hasher: &mut Sha256, bytes: &[u8]) -> FcpResult<()> {
    let length = u64::try_from(bytes.len()).map_err(|_| invalid_database())?;
    hasher.update(length.to_be_bytes());
    hasher.update(bytes);
    Ok(())
}

impl SqliteStore {
    pub(crate) fn open(path: &Path) -> FcpResult<(Self, CatalogSnapshot)> {
        Self::open_with_policy(path, false)
    }

    /// Restore never provisions a replacement database or upgrades an old
    /// format. Only an existing catalog can match independently retained
    /// checkpoint custody.
    pub(crate) fn open_for_restore(path: &Path) -> FcpResult<(Self, CatalogSnapshot)> {
        Self::open_with_policy(path, true)
    }

    fn open_with_policy(path: &Path, restore: bool) -> FcpResult<(Self, CatalogSnapshot)> {
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(storage_error(
                "Cron database requires an absolute file path",
            ));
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
                return Err(storage_error(
                    "Cron state directory must not grant group or public write access",
                ));
            }
        }
        check_sidecars(path)?;
        let created = if regular_file(path)?.is_none() {
            if restore {
                return Err(storage_error(
                    "Cron checkpoint restore requires an existing catalog",
                ));
            }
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
        } else {
            false
        };
        let meta = regular_file(path)?.ok_or_else(invalid_database)?;
        if !created && meta.len() == 0 {
            return Err(storage_error(
                "Existing cron database is empty; restore its prior state before reopening",
            ));
        }
        let database_path = fs::canonicalize(parent)
            .map_err(|_| storage_error("Cannot resolve cron state directory"))?
            .join(path.file_name().ok_or_else(invalid_database)?);
        #[cfg(unix)]
        let directory = fs::File::open(database_path.parent().ok_or_else(invalid_database)?)
            .map_err(|_| storage_error("Cannot retain the cron state directory"))?;
        let mut db = Connection::open_with_flags(
            &database_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(db_error)?;
        db.busy_timeout(Duration::ZERO).map_err(db_error)?;
        db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 1024 * 1024)
            .map_err(db_error)?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA locking_mode=EXCLUSIVE; PRAGMA synchronous=EXTRA;",
        )
        .map_err(db_error)?;
        // A committed exclusive transaction keeps this connection's SQLite
        // writer lock until close. The lock follows the database inode.
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Exclusive)
            .map_err(db_error)?;
        let journal: String = tx
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .map_err(db_error)?;
        if journal != "delete" {
            return Err(storage_error("Cron database requires DELETE journal mode"));
        }
        let app: i64 = tx
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .map_err(db_error)?;
        let version: i64 = tx
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(db_error)?;
        let schema_size: i64 = tx
            .query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))
            .map_err(db_error)?;
        if created && app == 0 && version == 0 && schema_size == 0 && meta.len() == 0 {
            for ddl in [META, SCHEDULES, EXECUTIONS] {
                tx.execute_batch(ddl).map_err(db_error)?;
            }
            initialize_identity(&tx)?;
            tx.pragma_update(None, "application_id", APPLICATION_ID)
                .map_err(db_error)?;
            tx.pragma_update(None, "user_version", VERSION)
                .map_err(db_error)?;
            tx.execute("INSERT INTO cron_meta VALUES(1, 0, NULL)", [])
                .map_err(db_error)?;
        } else {
            if app != APPLICATION_ID
                || (version != VERSION && (restore || version != PREVIOUS_VERSION))
            {
                return Err(invalid_database());
            }
            // Verify the format before allowing any application writes. This
            // also rules out unexpected triggers, views or explicit indexes.
            validate_schema(&tx, version == VERSION)?;
        }
        // The entire index must fit in memory after restart. Bound the database
        // before scanning records and apply the same ceiling to future growth.
        let page_size: i64 = tx
            .query_row("PRAGMA page_size", [], |r| r.get(0))
            .map_err(db_error)?;
        if !(512..=65_536).contains(&page_size) {
            return Err(invalid_database());
        }
        let max_pages = 512 * 1024 * 1024 / page_size;
        let actual_limit: i64 = tx
            .query_row(&format!("PRAGMA max_page_count={max_pages}"), [], |r| {
                r.get(0)
            })
            .map_err(db_error)?;
        if actual_limit > max_pages {
            return Err(storage_error(
                "Cron database exceeds the 512 MiB recovery limit",
            ));
        }
        let (revision, lease_seq) = read_metadata(&tx)?;
        let (snapshot, catalog_cost) = load_catalog(&tx, lease_seq)?;
        if version == PREVIOUS_VERSION {
            // Upgrade only after validating the complete bounded old catalog.
            // This transaction adds identity without copying records, changing
            // their order, or renewing the existing revision/lease frontier.
            initialize_identity(&tx)?;
            tx.pragma_update(None, "user_version", VERSION)
                .map_err(db_error)?;
        }
        let catalog_id = read_identity(&tx)?;
        tx.commit().map_err(db_error)?;
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        let store = Self {
            connection: db,
            #[cfg(unix)]
            directory,
            path: path.to_owned(),
            #[cfg(unix)]
            identity,
            catalog_id,
            revision,
            lease_seq,
            schedule_count: snapshot.schedules.len(),
            execution_count: snapshot.executions.len(),
            catalog_cost,
            fenced: false,
        };
        store.check_ready()?;
        Ok((store, snapshot))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn check_ready(&self) -> FcpResult<()> {
        if self.fenced {
            return Err(storage_error(
                "Cron storage requires reopening after a failed transaction",
            ));
        }
        let meta = regular_file(&self.path)?.ok_or_else(invalid_database)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (meta.dev(), meta.ino()) != self.identity {
                return Err(storage_error(
                    "Cron database was replaced; reopen the catalog",
                ));
            }
        }
        #[cfg(not(unix))]
        let _ = meta;
        check_sidecars(&self.path)
    }

    /// Flush and commit to the exact ordered catalog while retaining SQLite's
    /// exclusive writer lock. Repeated captures of unchanged state are equal;
    /// capture itself never spends a revision or advances the lease.
    pub(crate) fn handoff_checkpoint(&mut self) -> FcpResult<CatalogCheckpoint> {
        let result = self.handoff_checkpoint_inner();
        if result.is_err() {
            self.fenced = true;
        }
        result
    }

    fn handoff_checkpoint_inner(&mut self) -> FcpResult<CatalogCheckpoint> {
        self.check_ready()?;
        // All mutations commit with synchronous=EXTRA, including SQLite's
        // database and rollback-journal directory synchronization. Flush via
        // SQLite rather than opening a second database fd: closing any such fd
        // would release this process's POSIX byte-range locks behind its VFS.
        self.connection.cache_flush().map_err(db_error)?;
        #[cfg(unix)]
        self.directory
            .sync_all()
            .map_err(|_| storage_error("Cannot synchronize cron checkpoint directory"))?;
        self.check_file_size()?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Exclusive)
            .map_err(db_error)?;
        let checkpoint = checkpoint_catalog(
            &tx,
            self.catalog_id,
            self.revision,
            self.lease_seq,
            self.schedule_count,
            self.execution_count,
            self.catalog_cost,
        )?;
        tx.commit().map_err(db_error)?;
        self.check_ready()?;
        self.check_file_size()?;
        Ok(checkpoint)
    }

    fn check_file_size(&self) -> FcpResult<()> {
        let pages: i64 = self
            .connection
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .map_err(db_error)?;
        let page_size: i64 = self
            .connection
            .query_row("PRAGMA page_size", [], |r| r.get(0))
            .map_err(db_error)?;
        let expected = pages
            .checked_mul(page_size)
            .filter(|bytes| (512..=512 * 1024 * 1024).contains(bytes))
            .ok_or_else(invalid_database)?;
        let expected = u64::try_from(expected).map_err(|_| invalid_database())?;
        if regular_file(&self.path)?
            .ok_or_else(invalid_database)?
            .len()
            != expected
        {
            return Err(storage_error(
                "Cron database length changed outside its committed catalog",
            ));
        }
        Ok(())
    }

    /// A valid but different catalog is never substituted for retained custody.
    pub(crate) fn verify_handoff_checkpoint(
        &mut self,
        expected: &CatalogCheckpoint,
    ) -> FcpResult<()> {
        if self.handoff_checkpoint()? != *expected {
            return Err(storage_error(
                "Cron catalog does not match the exact handoff checkpoint",
            ));
        }
        Ok(())
    }

    pub(crate) fn commit(
        &mut self,
        lease_seq: Option<u64>,
        edit: StoreEdit<'_>,
        max_executions: usize,
    ) -> FcpResult<()> {
        let result = self.commit_inner(lease_seq, edit, max_executions);
        // A capacity refusal is decided before any transaction starts. Keep
        // serving the existing catalog. Storage and integrity failures still
        // require recovery, and a transaction in progress has already fenced itself.
        if result
            .as_ref()
            .is_err_and(|error| !matches!(error, FcpError::InvalidRequest { .. }))
        {
            self.fenced = true;
        }
        result
    }

    fn commit_inner(
        &mut self,
        lease_seq: Option<u64>,
        edit: StoreEdit<'_>,
        max_executions: usize,
    ) -> FcpResult<()> {
        self.check_ready()?;
        if read_identity(&self.connection)? != self.catalog_id
            || read_metadata(&self.connection)? != (self.revision, self.lease_seq)
        {
            return Err(invalid_database());
        }
        if lease_seq < self.lease_seq || !(1..=MAX_EXECUTIONS).contains(&max_executions) {
            return Err(storage_error(
                "Cron storage refused a stale fence or invalid history bound",
            ));
        }
        let new_count = self.execution_count + usize::from(matches!(edit, StoreEdit::Trigger(_)));
        let prune = new_count.saturating_sub(max_executions);
        if lease_seq == self.lease_seq && matches!(edit, StoreEdit::None) && prune == 0 {
            return Ok(());
        }
        let revision = self.revision.checked_add(1).ok_or_else(invalid_database)?;
        let schedule_count = match edit {
            StoreEdit::Create(_) => self
                .schedule_count
                .checked_add(1)
                .filter(|count| *count <= MAX_SCHEDULES)
                .ok_or_else(capacity_error)?,
            StoreEdit::Delete(_) => self
                .schedule_count
                .checked_sub(1)
                .ok_or_else(invalid_database)?,
            StoreEdit::None | StoreEdit::Update(_) | StoreEdit::Trigger(_) => self.schedule_count,
        };
        let record = match edit {
            StoreEdit::Create(schedule) | StoreEdit::Update(schedule) => Some(encode(schedule)?),
            StoreEdit::Trigger(execution) => Some(encode(execution)?),
            _ => None,
        };
        let added_cost = record.as_deref().map_or(0, record_cost);
        let replaced_id = match edit {
            StoreEdit::Delete(id) => Some(id),
            StoreEdit::Update(schedule) => Some(schedule.id.as_str()),
            _ => None,
        };
        let deleted_cost = if let Some(id) = replaced_id {
            let cost: i64 = self
                .connection
                .query_row("SELECT cost FROM cron_schedules WHERE id=?1", [id], |r| {
                    r.get(0)
                })
                .map_err(db_error)?;
            usize::try_from(cost).map_err(|_| invalid_database())?
        } else {
            0
        };
        let pruned_cost = if prune == 0 {
            0
        } else {
            let cost: i64 = self.connection.query_row("SELECT coalesce(sum(cost),0) FROM (SELECT cost FROM cron_executions ORDER BY ordinal LIMIT ?1)",
                [i64::try_from(prune).map_err(|_| invalid_database())?], |r| r.get(0)).map_err(db_error)?;
            usize::try_from(cost).map_err(|_| invalid_database())?
        };
        let catalog_cost = self
            .catalog_cost
            .checked_sub(deleted_cost)
            .and_then(|n| n.checked_sub(pruned_cost))
            .and_then(|n| n.checked_add(added_cost))
            .ok_or_else(invalid_database)?;
        if catalog_cost > MAX_CATALOG_COST {
            return Err(capacity_error());
        }
        let stored_cost = i64::try_from(added_cost).map_err(|_| invalid_database())?;

        // After a storage error the caller must reopen and recover SQLite's
        // committed state before dispatching another operation.
        self.fenced = true;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Exclusive)
            .map_err(db_error)?;
        match edit {
            StoreEdit::Create(s) => {
                tx.execute("INSERT INTO cron_schedules(id,name,cost,record) VALUES(?1,?2,?3,?4)",
                    params![s.id, s.name, stored_cost, record]).map_err(db_error)?;
            }
            StoreEdit::Update(s) => {
                if tx.execute("UPDATE cron_schedules SET name=?2,cost=?3,record=?4 WHERE id=?1",
                    params![s.id, s.name, stored_cost, record]).map_err(db_error)? != 1 {
                    return Err(invalid_database());
                }
            }
            StoreEdit::Delete(id) => {
                if tx.execute("DELETE FROM cron_schedules WHERE id=?1", [id]).map_err(db_error)? != 1 {
                    return Err(invalid_database());
                }
            }
            StoreEdit::Trigger(e) => {
                if tx.execute("INSERT INTO cron_executions(id,cost,record) SELECT ?1,?2,?3 WHERE EXISTS(SELECT 1 FROM cron_schedules WHERE id=?4)",
                    params![e.id, stored_cost, record, e.schedule_id]).map_err(db_error)? != 1 {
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
        if tx
            .execute(
                "UPDATE cron_meta SET revision=?1, lease=?2 WHERE singleton=1 AND revision=?3",
                params![
                    revision,
                    lease.as_ref().map(|bytes| bytes.as_slice()),
                    self.revision
                ],
            )
            .map_err(db_error)?
            != 1
        {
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
        self.schedule_count = schedule_count;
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
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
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
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else {
            match byte {
                b'"' => quoted = true,
                b'{' | b'[' => {
                    if depth > 0 {
                        cost += if byte == b'{' { 1024 } else { 128 };
                    }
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

fn decode<T: DeserializeOwned>(
    row: &rusqlite::Row<'_>,
    col: usize,
    used: &mut usize,
) -> FcpResult<T> {
    let bytes = row
        .get_ref(col)
        .map_err(db_error)?
        .as_blob()
        .map_err(|_| invalid_database())?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(invalid_database());
    }
    let cost = record_cost(bytes);
    let stored_cost = usize::try_from(row.get::<_, i64>(col - 1).map_err(db_error)?)
        .map_err(|_| invalid_database())?;
    if stored_cost != cost {
        return Err(invalid_database());
    }
    *used = used
        .checked_add(cost)
        .filter(|sum| *sum <= MAX_CATALOG_COST)
        .ok_or_else(invalid_database)?;
    serde_json::from_slice(bytes).map_err(|_| invalid_database())
}

fn load_catalog(db: &Connection, lease_seq: Option<u64>) -> FcpResult<(CatalogSnapshot, usize)> {
    let mut used = 0;
    let mut snapshot = CatalogSnapshot {
        lease_seq,
        ..Default::default()
    };
    let mut stmt = db
        .prepare("SELECT id,name,cost,record FROM cron_schedules ORDER BY ordinal")
        .map_err(db_error)?;
    let mut rows = stmt.query([]).map_err(db_error)?;
    while let Some(row) = rows.next().map_err(db_error)? {
        if snapshot.schedules.len() >= MAX_SCHEDULES {
            return Err(invalid_database());
        }
        let schedule: Schedule = decode(row, 3, &mut used)?;
        if row.get_ref(0).map_err(db_error)?.as_str().ok() != Some(schedule.id.as_str())
            || row.get_ref(1).map_err(db_error)?.as_str().ok() != Some(schedule.name.as_str())
            || !validate_cron_expression(&schedule.expression)
        {
            return Err(invalid_database());
        }
        snapshot.schedules.push(schedule);
    }
    let mut stmt = db
        .prepare("SELECT id,cost,record FROM cron_executions ORDER BY ordinal")
        .map_err(db_error)?;
    let mut rows = stmt.query([]).map_err(db_error)?;
    while let Some(row) = rows.next().map_err(db_error)? {
        if snapshot.executions.len() >= MAX_EXECUTIONS {
            return Err(invalid_database());
        }
        let execution: Execution = decode(row, 2, &mut used)?;
        if row.get_ref(0).map_err(db_error)?.as_str().ok() != Some(execution.id.as_str()) {
            return Err(invalid_database());
        }
        snapshot.executions.push_back(execution);
    }
    Ok((snapshot, used))
}

fn checkpoint_catalog(
    db: &Connection,
    catalog_id: [u8; 16],
    revision: i64,
    lease_seq: Option<u64>,
    expected_schedules: usize,
    expected_executions: usize,
    expected_cost: usize,
) -> FcpResult<CatalogCheckpoint> {
    let app: i64 = db
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .map_err(db_error)?;
    let version: i64 = db
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(db_error)?;
    if app != APPLICATION_ID
        || version != VERSION
        || read_identity(db)? != catalog_id
        || read_metadata(db)? != (revision, lease_seq)
    {
        return Err(invalid_database());
    }
    validate_schema(db, true)?;
    let revision = u64::try_from(revision).map_err(|_| invalid_database())?;
    let mut hasher = Sha256::new();
    hash_field(&mut hasher, b"fcp.cron.sqlite-checkpoint.v1")?;
    hash_field(&mut hasher, CATALOG_SCOPE.as_bytes())?;
    hash_field(&mut hasher, &catalog_id)?;
    hasher.update(revision.to_be_bytes());
    hasher.update([u8::from(lease_seq.is_some())]);
    if let Some(sequence) = lease_seq {
        hasher.update(sequence.to_be_bytes());
    }

    // Stream one bounded record at a time. Hash its stored representation and
    // ordinal so reordering or rewriting an equal-sized record cannot preserve
    // the frontier. Each decoded row gets the same validation as recovery.
    let mut used = 0;
    let mut schedules = 0usize;
    hash_field(&mut hasher, b"cron_schedules")?;
    {
        let mut stmt = db
            .prepare("SELECT ordinal,id,name,cost,record FROM cron_schedules ORDER BY ordinal")
            .map_err(db_error)?;
        let mut rows = stmt.query([]).map_err(db_error)?;
        while let Some(row) = rows.next().map_err(db_error)? {
            if schedules >= MAX_SCHEDULES {
                return Err(invalid_database());
            }
            let schedule: Schedule = decode(row, 4, &mut used)?;
            if row.get_ref(1).map_err(db_error)?.as_str().ok() != Some(schedule.id.as_str())
                || row.get_ref(2).map_err(db_error)?.as_str().ok() != Some(schedule.name.as_str())
                || !validate_cron_expression(&schedule.expression)
            {
                return Err(invalid_database());
            }
            hash_record(&mut hasher, row, 4)?;
            schedules += 1;
        }
    }
    let schedule_count = u64::try_from(schedules).map_err(|_| invalid_database())?;
    hasher.update(schedule_count.to_be_bytes());

    let mut executions = 0usize;
    hash_field(&mut hasher, b"cron_executions")?;
    {
        let mut stmt = db
            .prepare("SELECT ordinal,id,cost,record FROM cron_executions ORDER BY ordinal")
            .map_err(db_error)?;
        let mut rows = stmt.query([]).map_err(db_error)?;
        while let Some(row) = rows.next().map_err(db_error)? {
            if executions >= MAX_EXECUTIONS {
                return Err(invalid_database());
            }
            let execution: Execution = decode(row, 3, &mut used)?;
            if row.get_ref(1).map_err(db_error)?.as_str().ok() != Some(execution.id.as_str()) {
                return Err(invalid_database());
            }
            hash_record(&mut hasher, row, 3)?;
            executions += 1;
        }
    }
    let execution_count = u64::try_from(executions).map_err(|_| invalid_database())?;
    hasher.update(execution_count.to_be_bytes());
    if schedules != expected_schedules || executions != expected_executions || used != expected_cost
    {
        return Err(invalid_database());
    }
    Ok(CatalogCheckpoint {
        catalog_id: Uuid::from_bytes(catalog_id).to_string(),
        revision,
        lease_seq,
        schedules: schedule_count,
        executions: execution_count,
        digest_sha256: format!("{:x}", hasher.finalize()),
    })
}

fn hash_record(hasher: &mut Sha256, row: &rusqlite::Row<'_>, record: usize) -> FcpResult<()> {
    let ordinal: i64 = row.get(0).map_err(db_error)?;
    let cost = u64::try_from(row.get::<_, i64>(record - 1).map_err(db_error)?)
        .map_err(|_| invalid_database())?;
    let bytes = row
        .get_ref(record)
        .map_err(db_error)?
        .as_blob()
        .map_err(|_| invalid_database())?;
    hasher.update(ordinal.to_be_bytes());
    hasher.update(cost.to_be_bytes());
    hash_field(hasher, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schedule() -> Schedule {
        Schedule {
            id: "s1".into(),
            name: "daily".into(),
            expression: "0 9 * * *".into(),
            target_operation: "example.run".into(),
            payload: Some(serde_json::json!({"x":1})),
            enabled: true,
            revision: 0,
            created_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn edited_definition_and_execution_history_survive_reopen_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cron.sqlite3");
        let (mut store, _) = SqliteStore::open(&path).unwrap();
        let first = schedule();
        let second = Schedule {
            id: "s2".into(),
            name: "other".into(),
            ..first.clone()
        };
        let seq = Some(3);
        store.commit(seq, StoreEdit::Create(&first), 5).unwrap();
        store.commit(seq, StoreEdit::Create(&second), 5).unwrap();
        let history = execution("e1", &first);
        store.commit(seq, StoreEdit::Trigger(&history), 5).unwrap();
        let original_cost = store.catalog_cost;
        let edits = serde_json::json!({"name":"amended","payload":{"long":"x".repeat(512)}});
        let next = first.edited(0, edits.as_object().unwrap()).unwrap();
        store.commit(seq, StoreEdit::Update(&next), 5).unwrap();
        assert!(store.catalog_cost > original_cost);
        let checkpoint = store.handoff_checkpoint().unwrap();
        drop(store);
        let (mut reopened, snapshot) = SqliteStore::open(&path).unwrap();
        assert_eq!(snapshot.schedules, [next.clone(), second]);
        assert_eq!(snapshot.executions.front(), Some(&history));
        assert_eq!(reopened.handoff_checkpoint().unwrap(), checkpoint);
        let cleared = next
            .edited(1, serde_json::json!({"payload":null}).as_object().unwrap())
            .unwrap();
        reopened
            .commit(seq, StoreEdit::Update(&cleared), 5)
            .unwrap();
        assert!(reopened.catalog_cost < original_cost);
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
            let e = Execution {
                id: id.into(),
                schedule_id: s.id.clone(),
                triggered_at: s.created_at.clone(),
                status: "triggered".into(),
            };
            store.commit(seq, StoreEdit::Trigger(&e), 2).unwrap();
        }
        assert!(store.commit(Some(1), StoreEdit::Delete(&s.id), 2).is_err());
        drop(store);
        let (mut store, restored) = SqliteStore::open(&path).unwrap();
        assert_eq!(restored.schedules, vec![s.clone()]);
        assert_eq!(
            restored
                .executions
                .iter()
                .map(|e| e.id.as_str())
                .collect::<Vec<_>>(),
            ["e2", "e3"]
        );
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
        store
            .commit(Some(900), StoreEdit::Create(&schedule()), 4)
            .unwrap();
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
        assert!(matches!(
            store.commit(Some(1), StoreEdit::Create(&s), 1),
            Err(FcpError::InvalidRequest { .. })
        ));
        store.check_ready().unwrap();
        assert_eq!(store.schedule_count, 0);
        assert_eq!(store.lease_seq, None);

        // Dense arrays fit the per-record limit but consume additional
        // catalog capacity as separately allocated JSON values.
        s.payload = Some(serde_json::json!(vec![0u8; 100_000]));
        for n in 0..2 {
            s.id = format!("s{n}");
            s.name = format!("task {n}");
            store.commit(Some(2), StoreEdit::Create(&s), 1).unwrap();
        }
        let before_rejection = store.handoff_checkpoint().unwrap();
        s.id = "over-budget".into();
        s.name = "over-budget".into();
        assert!(matches!(
            store.commit(Some(3), StoreEdit::Create(&s), 1),
            Err(FcpError::InvalidRequest { .. })
        ));
        // An oversized replacement must also leave the old record available
        // for an immediate valid edit using its original revision.
        s.id = "s0".into();
        s.name = "task 0".into();
        s.payload = Some(serde_json::json!({"text":"x".repeat(MAX_RECORD_BYTES)}));
        assert!(matches!(
            store.commit(Some(3), StoreEdit::Update(&s), 1),
            Err(FcpError::InvalidRequest { .. })
        ));
        assert_eq!(store.handoff_checkpoint().unwrap(), before_rejection);
        s.payload = None;
        let next = s
            .edited(0, serde_json::json!({"enabled":false}).as_object().unwrap())
            .unwrap();
        store.commit(Some(3), StoreEdit::Update(&next), 1).unwrap();
        drop(store);
        let (_, restored) = SqliteStore::open(&path).unwrap();
        assert_eq!(restored.schedules.len(), 2);
        assert_eq!(restored.schedules[0], next);
        assert_eq!(restored.lease_seq, Some(3));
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

    fn execution(id: &str, schedule: &Schedule) -> Execution {
        Execution {
            id: id.into(),
            schedule_id: schedule.id.clone(),
            triggered_at: schedule.created_at.clone(),
            status: "triggered".into(),
        }
    }

    fn create_v1_catalog(path: &Path, valid_record: bool) -> Schedule {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        drop(options.open(path).unwrap());
        let mut db = Connection::open(path).unwrap();
        let tx = db.transaction().unwrap();
        for ddl in [META, SCHEDULES, EXECUTIONS] {
            tx.execute_batch(ddl).unwrap();
        }
        tx.pragma_update(None, "application_id", APPLICATION_ID)
            .unwrap();
        tx.pragma_update(None, "user_version", PREVIOUS_VERSION)
            .unwrap();
        tx.execute(
            "INSERT INTO cron_meta VALUES(1, 42, ?1)",
            [u64::MAX.to_be_bytes().as_slice()],
        )
        .unwrap();
        let schedule = schedule();
        let record = encode(&schedule).unwrap();
        let cost = i64::try_from(record_cost(&record) + usize::from(!valid_record)).unwrap();
        tx.execute(
            "INSERT INTO cron_schedules(id,name,cost,record) VALUES(?1,?2,?3,?4)",
            params![schedule.id, schedule.name, cost, record],
        )
        .unwrap();
        let event = execution("v1-execution", &schedule);
        let record = encode(&event).unwrap();
        tx.execute(
            "INSERT INTO cron_executions(id,cost,record) VALUES(?1,?2,?3)",
            params![
                event.id,
                i64::try_from(record_cost(&record)).unwrap(),
                record
            ],
        )
        .unwrap();
        tx.commit().unwrap();
        schedule
    }

    #[test]
    fn handoff_frontier_is_stable_bounded_and_retains_writer_custody() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cron.sqlite3");
        let (mut store, _) = SqliteStore::open(&path).unwrap();
        let mut schedule = schedule();
        schedule.payload = Some(serde_json::json!({"secret": "cron-handoff-payload-canary"}));
        store
            .commit(Some(u64::MAX), StoreEdit::Create(&schedule), 4)
            .unwrap();
        let event = execution("private-execution-id", &schedule);
        store
            .commit(Some(u64::MAX), StoreEdit::Trigger(&event), 4)
            .unwrap();
        let before = fs::read(&path).unwrap();
        let checkpoint = store.handoff_checkpoint().unwrap();
        store.commit(Some(u64::MAX), StoreEdit::None, 4).unwrap();
        assert_eq!(store.handoff_checkpoint().unwrap(), checkpoint);
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(checkpoint.revision, 2);
        assert_eq!(checkpoint.lease_seq, Some(u64::MAX));
        assert_eq!((checkpoint.schedules, checkpoint.executions), (1, 1));
        let encoded = serde_json::to_string(&checkpoint).unwrap();
        assert!(encoded.len() < 512);
        for private in [
            "cron-handoff-payload-canary",
            "private-execution-id",
            "example.run",
            "daily",
        ] {
            assert!(!encoded.contains(private));
        }
        assert!(SqliteStore::open_for_restore(&path).is_err());
        drop(store);

        let (mut restored, snapshot) = SqliteStore::open_for_restore(&path).unwrap();
        assert_eq!(snapshot.schedules, vec![schedule]);
        assert_eq!(snapshot.executions, VecDeque::from([event]));
        assert_eq!(snapshot.lease_seq, Some(u64::MAX));
        restored.verify_handoff_checkpoint(&checkpoint).unwrap();
        assert_eq!(restored.handoff_checkpoint().unwrap(), checkpoint);
        assert!(SqliteStore::open(&path).is_err());
    }

    #[test]
    fn restore_never_creates_or_upgrades_and_v1_upgrade_preserves_data_and_fences() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.sqlite3");
        assert!(SqliteStore::open_for_restore(&missing).is_err());
        assert!(!missing.exists());

        let path = dir.path().join("cron.sqlite3");
        let schedule = create_v1_catalog(&path, true);
        let before = fs::read(&path).unwrap();
        assert!(SqliteStore::open_for_restore(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        let (mut upgraded, snapshot) = SqliteStore::open(&path).unwrap();
        assert_eq!(snapshot.schedules, vec![schedule]);
        assert_eq!(snapshot.executions[0].id, "v1-execution");
        assert_eq!(snapshot.lease_seq, Some(u64::MAX));
        let checkpoint = upgraded.handoff_checkpoint().unwrap();
        assert_eq!(checkpoint.revision, 42);
        upgraded
            .commit(Some(u64::MAX), StoreEdit::None, 10)
            .unwrap();
        assert_eq!(upgraded.handoff_checkpoint().unwrap(), checkpoint);
        drop(upgraded);
        let (mut reopened, _) = SqliteStore::open_for_restore(&path).unwrap();
        reopened.verify_handoff_checkpoint(&checkpoint).unwrap();
    }

    #[test]
    fn invalid_v1_catalog_is_never_partially_upgraded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cron.sqlite3");
        create_v1_catalog(&path, false);
        let before = fs::read(&path).unwrap();
        assert!(SqliteStore::open(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        let db = Connection::open(&path).unwrap();
        assert_eq!(
            db.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            PREVIOUS_VERSION
        );
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name='cron_identity'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn handoff_frontier_commits_lease_retention_and_empty_catalog_mutations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cron.sqlite3");
        let (mut store, _) = SqliteStore::open(&path).unwrap();
        let empty = store.handoff_checkpoint().unwrap();
        store.commit(Some(5), StoreEdit::None, 2).unwrap();
        let leased = store.handoff_checkpoint().unwrap();
        assert_ne!(leased, empty);
        assert_eq!(leased.revision, empty.revision + 1);
        let schedule = schedule();
        store
            .commit(Some(5), StoreEdit::Create(&schedule), 2)
            .unwrap();
        store
            .commit(Some(5), StoreEdit::Delete(&schedule.id), 2)
            .unwrap();
        let empty_again = store.handoff_checkpoint().unwrap();
        assert_eq!(empty_again.schedules, leased.schedules);
        assert_ne!(empty_again.digest_sha256, leased.digest_sha256);
        assert_eq!(empty_again.revision, leased.revision + 2);

        store
            .commit(Some(5), StoreEdit::Create(&schedule), 2)
            .unwrap();
        for id in ["e1", "e2"] {
            store
                .commit(Some(5), StoreEdit::Trigger(&execution(id, &schedule)), 2)
                .unwrap();
        }
        let before_trim = store.handoff_checkpoint().unwrap();
        store.commit(Some(5), StoreEdit::None, 1).unwrap();
        let trimmed = store.handoff_checkpoint().unwrap();
        assert_eq!(trimmed.executions, 1);
        assert_eq!(trimmed.revision, before_trim.revision + 1);
        assert!(store.verify_handoff_checkpoint(&before_trim).is_err());
        drop(store);
        let (mut restored, snapshot) = SqliteStore::open_for_restore(&path).unwrap();
        assert_eq!(snapshot.executions[0].id, "e2");
        restored.verify_handoff_checkpoint(&trimmed).unwrap();
    }

    #[test]
    fn checkpoint_rejects_older_backup_and_recreated_catalog() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cron.sqlite3");
        let (mut store, _) = SqliteStore::open(&path).unwrap();
        let schedule = schedule();
        store
            .commit(Some(9), StoreEdit::Create(&schedule), 2)
            .unwrap();
        let old = store.handoff_checkpoint().unwrap();
        let old_bytes = fs::read(&path).unwrap();
        store
            .commit(Some(10), StoreEdit::Trigger(&execution("e1", &schedule)), 2)
            .unwrap();
        let checkpoint = store.handoff_checkpoint().unwrap();
        assert!(store.verify_handoff_checkpoint(&old).is_err());
        drop(store);

        fs::write(&path, &old_bytes).unwrap();
        let (mut old_store, _) = SqliteStore::open_for_restore(&path).unwrap();
        assert!(old_store.verify_handoff_checkpoint(&checkpoint).is_err());
        assert_eq!(old_store.handoff_checkpoint().unwrap(), old);
        drop(old_store);

        let replacement_path = dir.path().join("replacement.sqlite3");
        let (mut replacement, _) = SqliteStore::open(&replacement_path).unwrap();
        replacement
            .commit(Some(9), StoreEdit::Create(&schedule), 2)
            .unwrap();
        let replacement_checkpoint = replacement.handoff_checkpoint().unwrap();
        assert_ne!(replacement_checkpoint.catalog_id, old.catalog_id);
        assert_eq!(replacement_checkpoint.revision, old.revision);
        drop(replacement);
        fs::copy(&replacement_path, &path).unwrap();
        let (mut replacement, _) = SqliteStore::open_for_restore(&path).unwrap();
        assert!(replacement.verify_handoff_checkpoint(&old).is_err());
    }

    #[test]
    fn checkpoint_rejects_record_and_order_changes_without_revision_advance() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cron.sqlite3");
        let (mut store, _) = SqliteStore::open(&path).unwrap();
        let first = schedule();
        let mut second = first.clone();
        second.id = "s2".into();
        second.name = "nightly".into();
        store.commit(Some(9), StoreEdit::Create(&first), 4).unwrap();
        store
            .commit(Some(9), StoreEdit::Create(&second), 4)
            .unwrap();
        store
            .commit(Some(9), StoreEdit::Trigger(&execution("e1", &first)), 4)
            .unwrap();
        let checkpoint = store.handoff_checkpoint().unwrap();
        let original = fs::read(&path).unwrap();
        drop(store);

        for mutation in ["payload", "target", "order", "execution", "lease"] {
            fs::write(&path, &original).unwrap();
            let db = Connection::open(&path).unwrap();
            match mutation {
                "payload" | "target" => {
                    let mut changed = first.clone();
                    if mutation == "payload" {
                        changed.payload = Some(serde_json::json!({"x": 2}));
                    } else {
                        changed.target_operation = "other.run".into();
                    }
                    let record = encode(&changed).unwrap();
                    db.execute(
                        "UPDATE cron_schedules SET record=?1,cost=?2 WHERE id=?3",
                        params![
                            record,
                            i64::try_from(record_cost(&record)).unwrap(),
                            first.id
                        ],
                    )
                    .unwrap();
                }
                "order" => {
                    db.execute("UPDATE cron_schedules SET ordinal=-ordinal", [])
                        .unwrap();
                }
                "execution" => {
                    let mut changed = execution("e1", &first);
                    changed.status = "completed".into();
                    let record = encode(&changed).unwrap();
                    db.execute(
                        "UPDATE cron_executions SET record=?1,cost=?2 WHERE id=?3",
                        params![
                            record,
                            i64::try_from(record_cost(&record)).unwrap(),
                            changed.id
                        ],
                    )
                    .unwrap();
                }
                "lease" => {
                    db.execute(
                        "UPDATE cron_meta SET lease=?1",
                        [8u64.to_be_bytes().as_slice()],
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            }
            drop(db);
            let (mut restored, _) = SqliteStore::open_for_restore(&path).unwrap();
            assert!(
                restored.verify_handoff_checkpoint(&checkpoint).is_err(),
                "{mutation}"
            );
        }
    }

    #[test]
    fn malformed_scope_or_identity_cannot_open_for_restore() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cron.sqlite3");
        let (store, _) = SqliteStore::open(&path).unwrap();
        drop(store);
        let original = fs::read(&path).unwrap();
        for mutation in ["scope", "identity"] {
            fs::write(&path, &original).unwrap();
            let db = Connection::open(&path).unwrap();
            db.execute_batch("PRAGMA ignore_check_constraints=ON")
                .unwrap();
            if mutation == "scope" {
                db.execute("UPDATE cron_identity SET scope='fcp.cron/z:private'", [])
                    .unwrap();
            } else {
                db.execute("UPDATE cron_identity SET catalog_id=zeroblob(16)", [])
                    .unwrap();
            }
            drop(db);
            assert!(SqliteStore::open_for_restore(&path).is_err(), "{mutation}");
        }
    }

    #[test]
    fn truncated_live_catalog_cannot_yield_a_cached_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cron.sqlite3");
        let (mut store, _) = SqliteStore::open(&path).unwrap();
        store
            .commit(Some(9), StoreEdit::Create(&schedule()), 4)
            .unwrap();
        store.handoff_checkpoint().unwrap();
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(0).unwrap();
        file.sync_all().unwrap();
        assert!(store.handoff_checkpoint().is_err());
        assert!(store.check_ready().is_err());
        assert!(store.commit(Some(10), StoreEdit::None, 4).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn replaced_live_database_keeps_old_writer_fenced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cron.sqlite3");
        let retained = dir.path().join("retained.sqlite3");
        let (mut source, _) = SqliteStore::open(&path).unwrap();
        source
            .commit(Some(2), StoreEdit::Create(&schedule()), 4)
            .unwrap();
        let checkpoint = source.handoff_checkpoint().unwrap();
        fs::rename(&path, &retained).unwrap();
        let (mut replacement, _) = SqliteStore::open(&path).unwrap();
        assert!(source.handoff_checkpoint().is_err());
        assert!(source.check_ready().is_err());
        assert!(replacement.verify_handoff_checkpoint(&checkpoint).is_err());
        assert!(SqliteStore::open(&retained).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn failed_same_process_open_cannot_release_the_live_sqlite_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cron.sqlite3");
        let (mut source, _) = SqliteStore::open(&path).unwrap();
        source
            .commit(Some(2), StoreEdit::Create(&schedule()), 4)
            .unwrap();
        source.handoff_checkpoint().unwrap();
        assert!(SqliteStore::open(&path).is_err());
        assert!(SqliteStore::open_for_restore(&path).is_err());

        // SQLite coordinates multiple connections inside this process itself.
        // Only a different process can reveal accidental release of its actual
        // POSIX lock by an unrelated raw database fd being closed.
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "storage::tests::checkpoint_sqlite_lock_child",
                "--nocapture",
            ])
            .env("FCP_CRON_LOCK_PROBE_DATABASE", &path)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "child lock check failed: {}{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(
            String::from_utf8_lossy(&child.stderr).contains("cron-checkpoint-writer-lock-held"),
            "child did not execute the lock assertion"
        );
        source.handoff_checkpoint().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn checkpoint_sqlite_lock_child() {
        let Some(path) = std::env::var_os("FCP_CRON_LOCK_PROBE_DATABASE") else {
            return;
        };
        let db =
            Connection::open_with_flags(PathBuf::from(path), OpenFlags::SQLITE_OPEN_READ_WRITE)
                .unwrap();
        db.busy_timeout(Duration::ZERO).unwrap();
        assert!(matches!(db.execute_batch("BEGIN EXCLUSIVE"),
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::DatabaseBusy
                    || error.code == rusqlite::ErrorCode::DatabaseLocked));
        eprintln!("cron-checkpoint-writer-lock-held");
    }
}
