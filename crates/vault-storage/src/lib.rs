//! Transactional SQLite persistence for v1 vault rows.
//!
//! [`VaultStore`] stores the encrypted rows of a [`VaultSnapshot`] in the
//! canonical v1 SQLite schema. It never receives a passphrase or a key and
//! never decrypts anything: authentication belongs to `vault-core`.
//!
//! Every connection enables SQLite's defensive mode, disables trusted schema,
//! triggers, and views, never enables extension loading, sets bounded limits,
//! and uses the rollback journal in `DELETE` mode with full synchronization
//! and secure deletion. Opening a vault checks the public header, the pragmas,
//! and the exact schema before any row is read.
//!
//! New vaults and backups are written to a temporary sibling file, closed,
//! flushed, checked, and then published without replacing an existing file:
//! with a hard link where the file system supports one, and otherwise, as on
//! FAT32, exFAT, and some network shares, by copying into a newly created
//! destination that is flushed and compared byte for byte with the temporary
//! file. A copied destination is visible at its final path while it is being
//! written; its SQLite header is written last, so an interrupted copy leaves a
//! file that [`VaultStore::open`] rejects as not a vault: as
//! [`StorageError::WrongFormat`], or as a truncated file if fewer than 100
//! bytes reached the disk. Such a file keeps the destination name, is not
//! listed as a stale temporary, and must be removed by hand.
//!
//! A call that returns an error after publishing removes the file it
//! published, so an error means no new file remains at the destination. See
//! [`VaultStore::create`] for the limits of that guarantee after a crash.
//!
//! A crash can leave temporary files named
//! `.<name>.lvault-tmp-<pid>-<8 hex digits>-<counter>.tmp`, and their
//! `-journal` sidecars, next to the destination `<name>`. Nothing removes
//! them automatically; [`VaultStore::stale_temporaries`] lists them and
//! [`VaultStore::remove_stale_temporary`] removes one.
//!
//! Standalone v1 snapshots carry no freshness proof. This crate cannot detect
//! the replacement of a whole vault file with an older valid snapshot.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{PoisonError, RwLock, RwLockReadGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::backup::{Backup, StepResult};
use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::{Connection, OpenFlags, TransactionBehavior, ffi, params};
use vault_format::v1::{
    self, PassphraseSlot, RecordId, RecordRow, VaultHeader, VaultId, VaultSnapshot,
};
use vault_format::{FormatError, preflight_snapshot};

mod agent_state;
mod permissions;
mod temporaries;

pub use agent_state::{AgentStateFile, AgentStateRow, MAX_AGENT_STATE_BYTES};
pub use permissions::broad_access_warning;
pub use temporaries::STALE_TEMPORARY_MIN_AGE;

/// Whether `name` is this crate's temporary name, or its journal, for a
/// destination file named `target`. Other crates use it to recognise
/// storage leftovers in their own working directories.
#[doc(hidden)]
pub fn is_temporary_name_for(name: &str, target: &str) -> bool {
    temporaries::parse_temp_name(name).is_some_and(|parsed| parsed.target == target)
}

/// The canonical v1 schema script.
const SCHEMA_V1: &str = include_str!("../../vault-format/schema/v1.sql");
/// ASCII `LVLT`.
const APPLICATION_ID: i64 = 0x4c56_4c54;
const USER_VERSION: i64 = 1;
const PAGE_SIZE: i64 = 4096;
/// The largest object plus room for the identifier, generation, and record
/// header, since SQLite applies the length limit to whole rows as well.
const MAX_LENGTH: i32 = 16 * 1024 * 1024 + 64 * 1024;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const BACKUP_ATTEMPTS: u32 = 50;
const BACKUP_PAUSE: Duration = Duration::from_millis(100);
const TEMP_ATTEMPTS: u32 = 16;
const PREFLIGHT_ATTEMPTS: u32 = 3;
const PREFLIGHT_PAUSE: Duration = Duration::from_millis(50);

const COMPARE_CHUNK: usize = 64 * 1024;
/// The SQLite database header, which the copy fallback writes last.
const SQLITE_HEADER_BYTES: usize = 100;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
type RetryHook = Box<dyn FnMut()>;

#[cfg(test)]
thread_local! {
    /// Runs on this thread before each repeated header check.
    static BEFORE_RETRY: std::cell::RefCell<Option<RetryHook>> =
        const { std::cell::RefCell::new(None) };
}

thread_local! {
    /// Whether publishing on this thread treats hard links as unsupported.
    static HARD_LINKS_DISABLED: Cell<bool> = const { Cell::new(false) };
    /// Whether publishing on this thread fails as if the parent directory
    /// could not be flushed after the file was published.
    static PARENT_SYNC_FAILS: Cell<bool> = const { Cell::new(false) };
}

/// Make publishing on the calling thread behave as if the file system did
/// not support hard links, so the copy fallback can be tested on any volume.
///
/// This is a test seam, not part of the supported API. It affects only the
/// calling thread.
#[doc(hidden)]
pub fn set_hard_links_disabled_for_tests(disabled: bool) {
    HARD_LINKS_DISABLED.with(|flag| flag.set(disabled));
}

/// Make publishing on the calling thread fail after the file is published, as
/// if flushing the parent directory had failed, so the cleanup of a failed
/// publish can be tested on any platform.
///
/// This is a test seam, not part of the supported API. It affects only the
/// calling thread.
#[doc(hidden)]
pub fn set_parent_sync_failure_for_tests(fail: bool) {
    PARENT_SYNC_FAILS.with(|flag| flag.set(fail));
}

/// A storage operation failed. Errors never carry row contents, SQL text, or
/// SQLite messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum StorageError {
    /// The destination or one of its journal sidecars already exists.
    AlreadyExists,
    /// The vault file does not exist.
    NotFound,
    /// The file is not a LorexisVault database.
    WrongFormat,
    /// The vault schema version is not supported by this reader.
    UnsupportedVersion,
    /// The database schema deviates from the canonical v1 schema.
    InvalidSchema,
    /// The stored vault differs from the snapshot the change was based on.
    Conflict,
    /// Another connection held the database lock past the busy timeout.
    Busy,
    /// The file framing or stored rows are invalid.
    Format(FormatError),
    /// A file system operation failed.
    Io(io::ErrorKind),
    /// SQLite failed with this extended result code.
    Sqlite(i32),
    /// The destination name ends in `-journal`, `-wal`, or `-shm`, so SQLite
    /// could treat it as a sidecar of another database and delete it, or it
    /// matches this crate's temporary file pattern, so the cleanup of stale
    /// temporaries could remove it.
    ReservedName,
    /// A `-wal` or `-shm` file sits next to the vault. v1 vaults never use
    /// write-ahead logging, so the file is not the vault's and is not removed.
    UnexpectedSidecar,
    /// The change would grow the vault past the 1 GiB v1 file limit. Nothing
    /// was written.
    TooLarge,
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists => f.write_str("vault file or journal already exists"),
            Self::NotFound => f.write_str("vault file not found"),
            Self::WrongFormat => f.write_str("not a LorexisVault database"),
            Self::UnsupportedVersion => f.write_str("unsupported vault schema version"),
            Self::InvalidSchema => f.write_str("vault schema deviates from the v1 schema"),
            Self::Conflict => f.write_str("vault changed since the snapshot was loaded"),
            Self::Busy => f.write_str("vault is locked by another connection"),
            Self::Format(error) => write!(f, "vault format error: {error}"),
            Self::Io(kind) => write!(f, "file system error: {kind}"),
            Self::Sqlite(code) => write!(f, "SQLite error code {code}"),
            Self::ReservedName => f.write_str(
                "destination name ends in -journal, -wal, or -shm, or is a temporary file name",
            ),
            Self::UnexpectedSidecar => {
                f.write_str("unexpected -wal or -shm file next to the vault")
            }
            Self::TooLarge => {
                f.write_str("change would exceed the 1 GiB vault file limit or the disk is full")
            }
        }
    }
}

impl std::error::Error for StorageError {}

impl From<FormatError> for StorageError {
    fn from(error: FormatError) -> Self {
        Self::Format(error)
    }
}

impl From<io::Error> for StorageError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::AlreadyExists => Self::AlreadyExists,
            io::ErrorKind::NotFound => Self::NotFound,
            kind => Self::Io(kind),
        }
    }
}

impl From<rusqlite::Error> for StorageError {
    fn from(error: rusqlite::Error) -> Self {
        match error {
            rusqlite::Error::SqliteFailure(failure, _) => {
                let code = i32::from(failure.extended_code);
                match code & 0xff {
                    ffi::SQLITE_BUSY | ffi::SQLITE_LOCKED => Self::Busy,
                    ffi::SQLITE_NOTADB => Self::WrongFormat,
                    ffi::SQLITE_FULL => Self::TooLarge,
                    ffi::SQLITE_CANTOPEN if code == ffi::SQLITE_CANTOPEN => Self::NotFound,
                    _ => Self::Sqlite(code),
                }
            }
            rusqlite::Error::InvalidColumnType(..)
            | rusqlite::Error::FromSqlConversionFailure(..)
            | rusqlite::Error::IntegralValueOutOfRange(..) => Self::Format(FormatError::Malformed),
            _ => Self::Sqlite(ffi::SQLITE_ERROR),
        }
    }
}

/// Map preflight results so a wrong identity or version reports the same
/// error whichever check detects it.
fn preflight_error(error: FormatError) -> StorageError {
    match error {
        FormatError::WrongFormat => StorageError::WrongFormat,
        FormatError::UnsupportedVersion => StorageError::UnsupportedVersion,
        other => StorageError::Format(other),
    }
}

/// An open v1 vault database.
pub struct VaultStore {
    conn: Connection,
    path: PathBuf,
}

impl fmt::Debug for VaultStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl VaultStore {
    /// Create a vault file holding `snapshot`.
    ///
    /// The rows are written to a temporary sibling file, which is closed,
    /// flushed, and checked, then published so an existing file is never
    /// replaced. The published file is reopened and must load back
    /// unchanged; otherwise it is removed and the error is returned.
    ///
    /// An error means that no new file remains at `path`, with two limits.
    /// The vault is kept if another connection holds it locked
    /// ([`StorageError::Busy`]), because someone else is then using it. And
    /// if flushing the parent directory fails, the published file is removed,
    /// but that removal may not be durable either: after a crash the file can
    /// reappear. It is then a complete, flushed vault holding `snapshot`,
    /// never a partial one.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::AlreadyExists`] if the path or one of its
    /// journal sidecars exists, a format error for an invalid snapshot, and
    /// I/O or SQLite errors otherwise.
    pub fn create(path: &Path, snapshot: &VaultSnapshot) -> Result<Self, StorageError> {
        snapshot.validate_structure()?;
        refuse_existing(path)?;
        let temp = TempFile::new(path)?;
        {
            let mut conn = open_connection(temp.path(), false)?;
            conn.execute_batch(&schema_script())?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            write_header_and_slot(&tx, snapshot, true)?;
            for record in &snapshot.records {
                upsert_record(&tx, record)?;
            }
            tx.commit()?;
            close(conn)?;
        }
        temp.seal()?;
        temp.publish(path)?;
        Self::open_published_or_remove(path, snapshot)
    }

    /// Reopen the vault that `create` just published at `path` and require
    /// it to hold `snapshot`. On any failure the file, which this call
    /// created, is removed after the store is closed.
    fn open_published_or_remove(
        path: &Path,
        snapshot: &VaultSnapshot,
    ) -> Result<Self, StorageError> {
        let checked = Self::open(path).and_then(|store| {
            if same_snapshot(&store.load()?, snapshot) {
                Ok(store)
            } else {
                Err(StorageError::Format(FormatError::InvalidSnapshot))
            }
        });
        // Another process may have opened the new file already; only remove it
        // when this call could read it and found other contents, or could not
        // open it at all for a reason other than a lock.
        if matches!(&checked, Err(error) if *error != StorageError::Busy) {
            let _ = fs::remove_file(path);
        }
        checked
    }

    /// Open an existing vault for reading and writing.
    ///
    /// A closed vault is preflighted before SQLite opens it. If a rollback
    /// journal is present, SQLite performs its hot-journal recovery first and
    /// the recovered file is then checked. WAL files and WAL sidecars are
    /// rejected.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] for a missing file,
    /// [`StorageError::WrongFormat`], [`StorageError::UnsupportedVersion`], or
    /// [`StorageError::InvalidSchema`] for a file outside the v1 profile, and
    /// a format error for an invalid header.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        refuse_wal_sidecars(path)?;
        let journal = sidecar(path, "-journal");
        // With a journal present, SQLite recovers or waits for the writer and
        // the file is checked afterwards under a shared lock. Another process
        // may also commit between the journal check and the header read, so a
        // failed preflight is retried before it is reported.
        let mut attempt = 0;
        loop {
            let (header, len) = read_header(path)?;
            check_rollback_header(&header)?;
            if exists(&journal)? {
                break;
            }
            match preflight_snapshot(&header, len) {
                Ok(()) => break,
                Err(_) if exists(&journal)? => break,
                Err(error) if attempt + 1 >= PREFLIGHT_ATTEMPTS => {
                    return Err(preflight_error(error));
                }
                Err(_) => {
                    attempt += 1;
                    pause_before_retry();
                }
            }
        }
        Self::open_verified(path, false)
    }

    /// Open a standalone snapshot read-only, such as staged restore input.
    ///
    /// The file must have no journal sidecars and must pass the snapshot
    /// preflight before SQLite opens it.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Format`] with [`FormatError::InvalidSnapshot`]
    /// if a journal sidecar exists, and the errors of [`Self::open`]
    /// otherwise.
    pub fn open_untrusted_snapshot(path: &Path) -> Result<Self, StorageError> {
        refuse_wal_sidecars(path)?;
        if exists(&sidecar(path, "-journal"))? {
            return Err(StorageError::Format(FormatError::InvalidSnapshot));
        }
        let (header, len) = read_header(path)?;
        preflight_snapshot(&header, len).map_err(preflight_error)?;
        Self::open_verified(path, true)
    }

    fn open_verified(path: &Path, read_only: bool) -> Result<Self, StorageError> {
        let conn = open_connection(path, read_only)?;
        verify(&conn, path)?;
        let mode: String =
            conn.pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("delete") {
            return Err(StorageError::InvalidSchema);
        }
        Ok(Self {
            conn,
            path: path.to_path_buf(),
        })
    }

    /// The path this store was opened with.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Read all rows in one read transaction and check their structure.
    ///
    /// # Errors
    ///
    /// Returns a format error for missing, duplicate, or out-of-bounds rows,
    /// and [`StorageError::Busy`] if a writer holds the lock too long.
    pub fn load(&self) -> Result<VaultSnapshot, StorageError> {
        let _gate = transaction_gate();
        let tx = self.conn.unchecked_transaction()?;
        let snapshot = read_snapshot(&tx)?;
        tx.commit()?;
        Ok(snapshot)
    }

    /// Atomically replace the stored rows `base` with `next`.
    ///
    /// The stored rows must equal `base` exactly, regardless of record order,
    /// inside the write transaction. `next` must be structurally valid and
    /// keep the vault identifier. Any failure rolls back and leaves `base`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Conflict`] if the stored rows differ from
    /// `base` or `next` changes the vault identifier, a format error for an
    /// invalid `next`, and [`StorageError::Busy`] if the lock is unavailable.
    pub fn commit(
        &mut self,
        base: &VaultSnapshot,
        next: &VaultSnapshot,
    ) -> Result<(), StorageError> {
        next.validate_structure()?;
        if next.header.vault_id != base.header.vault_id {
            return Err(StorageError::Conflict);
        }
        let _gate = transaction_gate();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored = read_snapshot(&tx)?;
        if !same_snapshot(&stored, base) {
            return Err(StorageError::Conflict);
        }
        write_header_and_slot(&tx, next, false)?;
        let old: BTreeMap<&RecordId, &RecordRow> = stored
            .records
            .iter()
            .map(|row| (&row.record_id, row))
            .collect();
        let new: BTreeMap<&RecordId, &RecordRow> = next
            .records
            .iter()
            .map(|row| (&row.record_id, row))
            .collect();
        {
            let mut delete = tx.prepare("DELETE FROM vault_record WHERE record_id = ?1")?;
            for id in old.keys().filter(|id| !new.contains_key(*id)) {
                if delete.execute(params![id.as_bytes()])? != 1 {
                    return Err(StorageError::Conflict);
                }
            }
        }
        for (id, row) in &new {
            if old.get(id) != Some(row) {
                upsert_record(&tx, row)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Write a consistent standalone copy of the vault to `destination`.
    ///
    /// The copy is made with the SQLite backup API into a temporary sibling
    /// of the destination, closed, flushed, preflighted, opened as an
    /// untrusted snapshot, and then published without replacing any file.
    /// If a step after publishing fails, the published copy is removed, with
    /// the crash caveat described for [`Self::create`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::AlreadyExists`] if the destination or one of
    /// its journal sidecars exists, [`StorageError::Busy`] if the source stays
    /// locked, and I/O, format, or SQLite errors otherwise.
    pub fn backup_to(&self, destination: &Path) -> Result<(), StorageError> {
        refuse_existing(destination)?;
        let temp = TempFile::new(destination)?;
        {
            let mut target = open_connection(temp.path(), false)?;
            {
                let _gate = transaction_gate();
                copy_all(&self.conn, &mut target)?;
            }
            let mode: String =
                target.pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))?;
            if !mode.eq_ignore_ascii_case("delete") {
                return Err(StorageError::InvalidSchema);
            }
            close(target)?;
        }
        temp.seal()?;
        let (header, len) = read_header(temp.path())?;
        preflight_snapshot(&header, len).map_err(preflight_error)?;
        Self::open_untrusted_snapshot(temp.path())?.load()?;
        temp.publish(destination)
    }
}

/// Copy every page of the source in a single step, under one read lock.
fn copy_all(source: &Connection, target: &mut Connection) -> Result<(), StorageError> {
    let backup = Backup::new(source, target)?;
    for _ in 0..BACKUP_ATTEMPTS {
        match backup.step(-1)? {
            StepResult::Done => return Ok(()),
            StepResult::More | StepResult::Busy | StepResult::Locked => {
                std::thread::sleep(BACKUP_PAUSE);
            }
            _ => return Err(StorageError::Sqlite(ffi::SQLITE_ERROR)),
        }
    }
    Err(StorageError::Busy)
}

/// The canonical schema script with line endings normalized.
fn schema_script() -> String {
    SCHEMA_V1.replace("\r\n", "\n")
}

/// One `sqlite_schema` entry, including its root page.
type SchemaEntry = (String, String, String, i64, Option<String>);

/// The `sqlite_schema` entries that the canonical script produces, read from
/// a fresh in-memory database so implicit indexes are included exactly.
fn canonical_schema(script: &str) -> Result<Vec<SchemaEntry>, StorageError> {
    let conn = Connection::open_in_memory()?;
    configure(&conn)?;
    conn.execute_batch(script)?;
    schema_entries(&conn)
}

fn schema_entries(conn: &Connection) -> Result<Vec<SchemaEntry>, StorageError> {
    let mut statement = conn.prepare(
        "SELECT type, name, tbl_name, rootpage, sql FROM sqlite_schema ORDER BY type, name LIMIT 64",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, Option<String>>(4)?,
        ))
    })?;
    let mut entries = Vec::new();
    for row in rows {
        let (kind, name, table, root, sql) = row.map_err(|_| StorageError::InvalidSchema)?;
        entries.push((
            kind,
            name,
            table,
            root,
            sql.map(|sql| sql.replace("\r\n", "\n")),
        ));
    }
    Ok(entries)
}

fn open_connection(path: &Path, read_only: bool) -> Result<Connection, StorageError> {
    let access = if read_only {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    };
    let conn = Connection::open_with_flags(path, access | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    configure(&conn)?;
    Ok(conn)
}

/// Apply the hardening settings that every connection uses. Extension
/// loading is never enabled.
///
/// `EXTRA` and `fullfsync` make a commit survive power loss before it is
/// reported. With a rollback journal the commit point is the journal's
/// removal, and only `EXTRA` flushes the directory after it. `fullfsync`
/// matters on macOS only. SQLite cannot flush directories on Windows.
fn configure(conn: &Connection) -> Result<(), StorageError> {
    for (option, enabled) in [
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
        (DbConfig::SQLITE_DBCONFIG_DQS_DDL, false),
        (DbConfig::SQLITE_DBCONFIG_DQS_DML, false),
        (DbConfig::SQLITE_DBCONFIG_WRITABLE_SCHEMA, false),
    ] {
        if conn.set_db_config(option, enabled)? != enabled {
            return Err(StorageError::Sqlite(ffi::SQLITE_ERROR));
        }
    }
    for (limit, value) in [
        (Limit::SQLITE_LIMIT_LENGTH, MAX_LENGTH),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 64 * 1024),
        (Limit::SQLITE_LIMIT_COLUMN, 64),
        (Limit::SQLITE_LIMIT_EXPR_DEPTH, 64),
        (Limit::SQLITE_LIMIT_COMPOUND_SELECT, 4),
        (Limit::SQLITE_LIMIT_VDBE_OP, 100_000),
        (Limit::SQLITE_LIMIT_FUNCTION_ARG, 8),
        (Limit::SQLITE_LIMIT_ATTACHED, 0),
        (Limit::SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 64),
        (Limit::SQLITE_LIMIT_VARIABLE_NUMBER, 16),
        (Limit::SQLITE_LIMIT_TRIGGER_DEPTH, 1),
        (Limit::SQLITE_LIMIT_WORKER_THREADS, 0),
    ] {
        conn.set_limit(limit, value)?;
    }
    conn.busy_timeout(BUSY_TIMEOUT)?;
    conn.execute_batch(
        "PRAGMA trusted_schema = OFF;
         PRAGMA synchronous = EXTRA;
         PRAGMA fullfsync = ON;
         PRAGMA secure_delete = ON;
         PRAGMA cell_size_check = ON;
         PRAGMA max_page_count = 262144;",
    )?;
    Ok(())
}

/// Check the pragmas and exact schema under a read lock, after SQLite has
/// recovered any hot journal, and the recovered file's raw header after that
/// lock is released.
///
/// The header is read through a separate handle, which must not happen while
/// this connection holds a lock; see [`HEADER_GATE`]. Another process can
/// therefore commit between the two checks and be caught halfway, so a failed
/// header check is repeated, each time after waiting for the writer.
fn verify(conn: &Connection, path: &Path) -> Result<(), StorageError> {
    let mut attempt = 1;
    loop {
        verify_schema(conn)?;
        let (header, len) = read_header(path)?;
        let checked = check_rollback_header(&header)
            .and_then(|()| preflight_snapshot(&header, len).map_err(preflight_error));
        match checked {
            Err(_) if attempt < PREFLIGHT_ATTEMPTS => {
                attempt += 1;
                pause_before_retry();
            }
            result => return result,
        }
    }
}

/// Give another process time to finish a commit before a repeated check.
fn pause_before_retry() {
    #[cfg(test)]
    BEFORE_RETRY.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook();
        }
    });
    std::thread::sleep(PREFLIGHT_PAUSE);
}

/// Check the pragmas and exact schema in one read transaction. Its first read
/// takes the shared lock and performs hot-journal recovery.
fn verify_schema(conn: &Connection) -> Result<(), StorageError> {
    let _gate = transaction_gate();
    let tx = conn.unchecked_transaction()?;
    let entries: i64 = tx.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;

    let pragma = |name: &str| -> Result<i64, StorageError> {
        Ok(tx.pragma_query_value(None, name, |row| row.get(0))?)
    };
    if pragma("application_id")? != APPLICATION_ID {
        return Err(StorageError::WrongFormat);
    }
    if pragma("user_version")? != USER_VERSION {
        return Err(StorageError::UnsupportedVersion);
    }
    if pragma("page_size")? != PAGE_SIZE {
        return Err(StorageError::InvalidSchema);
    }
    let mode: String = tx.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err(StorageError::InvalidSchema);
    }

    // Exact entries: no extra tables, columns, indexes, views, triggers, or
    // virtual tables, and the stored SQL must match the canonical text.
    let expected = canonical_schema(&schema_script())?;
    if usize::try_from(entries).ok() != Some(expected.len()) || schema_entries(&tx)? != expected {
        return Err(StorageError::InvalidSchema);
    }
    tx.commit()?;
    Ok(())
}

fn read_snapshot(conn: &Connection) -> Result<VaultSnapshot, StorageError> {
    let mut headers = Vec::new();
    {
        let mut statement = conn.prepare(
            "SELECT vault_id, active_generation, sealed_manifest FROM vault_header LIMIT 2",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            headers.push(VaultHeader {
                vault_id: VaultId::new(fixed(row.get(0)?)?)?,
                active_generation: v1::decode_generation(fixed(row.get(1)?)?)?,
                sealed_manifest: row.get(2)?,
            });
        }
    }
    let [header] = <[VaultHeader; 1]>::try_from(headers)
        .map_err(|_| StorageError::Format(FormatError::InvalidSnapshot))?;

    let mut slots = Vec::new();
    {
        let mut statement = conn.prepare(
            "SELECT salt, memory_kib, passes, lanes, wrapped_key FROM passphrase_slot LIMIT 2",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            slots.push(PassphraseSlot {
                salt: fixed(row.get(0)?)?,
                memory_kib: parameter(row.get(1)?)?,
                passes: parameter(row.get(2)?)?,
                lanes: parameter(row.get(3)?)?,
                wrapped_key: fixed(row.get(4)?)?,
            });
        }
    }
    let [slot] = <[PassphraseSlot; 1]>::try_from(slots)
        .map_err(|_| StorageError::Format(FormatError::InvalidSnapshot))?;

    let mut records = Vec::new();
    {
        let mut statement = conn.prepare(
            "SELECT record_id, generation, envelope FROM vault_record ORDER BY record_id LIMIT ?1",
        )?;
        let limit = i64::try_from(v1::MAX_RECORDS + 1).unwrap_or(i64::MAX);
        let mut rows = statement.query(params![limit])?;
        while let Some(row) = rows.next()? {
            if records.len() >= v1::MAX_RECORDS {
                return Err(StorageError::Format(FormatError::TooLarge));
            }
            records.push(RecordRow {
                record_id: RecordId::new(fixed(row.get(0)?)?)?,
                generation: v1::decode_generation(fixed(row.get(1)?)?)?,
                envelope: row.get(2)?,
            });
        }
    }
    let snapshot = VaultSnapshot {
        header,
        slot,
        records,
    };
    snapshot.validate_structure()?;
    Ok(snapshot)
}

fn fixed<const N: usize>(bytes: Vec<u8>) -> Result<[u8; N], StorageError> {
    <[u8; N]>::try_from(bytes).map_err(|_| StorageError::Format(FormatError::Malformed))
}

fn parameter(value: i64) -> Result<u32, StorageError> {
    u32::try_from(value).map_err(|_| StorageError::Format(FormatError::InvalidParameters))
}

fn write_header_and_slot(
    conn: &Connection,
    snapshot: &VaultSnapshot,
    insert: bool,
) -> Result<(), StorageError> {
    let header = &snapshot.header;
    let slot = &snapshot.slot;
    let generation = v1::encode_generation(header.active_generation);
    let (header_sql, slot_sql) = if insert {
        (
            "INSERT INTO vault_header (singleton, vault_id, active_generation, sealed_manifest) \
             VALUES (1, ?1, ?2, ?3)",
            "INSERT INTO passphrase_slot (singleton, salt, memory_kib, passes, lanes, wrapped_key) \
             VALUES (1, ?1, ?2, ?3, ?4, ?5)",
        )
    } else {
        (
            "UPDATE vault_header SET vault_id = ?1, active_generation = ?2, sealed_manifest = ?3 \
             WHERE singleton = 1",
            "UPDATE passphrase_slot SET salt = ?1, memory_kib = ?2, passes = ?3, lanes = ?4, \
             wrapped_key = ?5 WHERE singleton = 1",
        )
    };
    let changed = conn.execute(
        header_sql,
        params![
            header.vault_id.as_bytes(),
            &generation,
            &header.sealed_manifest
        ],
    )?;
    if changed != 1 {
        return Err(StorageError::Format(FormatError::InvalidSnapshot));
    }
    let changed = conn.execute(
        slot_sql,
        params![
            &slot.salt,
            slot.memory_kib,
            slot.passes,
            slot.lanes,
            &slot.wrapped_key
        ],
    )?;
    if changed != 1 {
        return Err(StorageError::Format(FormatError::InvalidSnapshot));
    }
    Ok(())
}

fn upsert_record(conn: &Connection, record: &RecordRow) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO vault_record (record_id, generation, envelope) VALUES (?1, ?2, ?3) \
         ON CONFLICT (record_id) DO UPDATE SET generation = excluded.generation, \
         envelope = excluded.envelope",
        params![
            record.record_id.as_bytes(),
            &v1::encode_generation(record.generation),
            &record.envelope
        ],
    )?;
    Ok(())
}

/// Compare snapshots exactly, ignoring record order.
fn same_snapshot(a: &VaultSnapshot, b: &VaultSnapshot) -> bool {
    if a.header != b.header || a.slot != b.slot || a.records.len() != b.records.len() {
        return false;
    }
    sorted_records(a) == sorted_records(b)
}

fn sorted_records(snapshot: &VaultSnapshot) -> Vec<&RecordRow> {
    let mut rows: Vec<&RecordRow> = snapshot.records.iter().collect();
    rows.sort_by_key(|row| row.record_id);
    rows
}

fn close(conn: Connection) -> Result<(), StorageError> {
    conn.close().map_err(|(_, error)| StorageError::from(error))
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn exists(path: &Path) -> Result<bool, StorageError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(StorageError::Io(error.kind())),
    }
}

/// Refuse a destination that exists or has a journal that SQLite could
/// later apply to a new file at that path.
fn refuse_existing(path: &Path) -> Result<(), StorageError> {
    if has_reserved_suffix(path) {
        return Err(StorageError::ReservedName);
    }
    for candidate in [
        path.to_path_buf(),
        sidecar(path, "-journal"),
        sidecar(path, "-wal"),
        sidecar(path, "-shm"),
    ] {
        if exists(&candidate)? {
            return Err(StorageError::AlreadyExists);
        }
    }
    Ok(())
}

/// Whether the file name ends like a SQLite sidecar. A new file with such a
/// name next to a database of the stem's name would be treated as that
/// database's journal or log and deleted or rejected when it is next opened.
/// Names that match the temporary file pattern are reserved as well, so
/// [`VaultStore::remove_stale_temporary`] can never match a vault.
#[doc(hidden)]
#[must_use]
pub fn has_reserved_suffix(path: &Path) -> bool {
    let Some(name) = path.file_name() else {
        return false;
    };
    // Windows drops trailing dots and spaces when it creates a file, and a
    // colon names an alternate data stream, so judge the name the file
    // system would use. Applying the same rule everywhere is only stricter.
    let name = name.to_string_lossy().to_ascii_lowercase();
    if name.contains(':') {
        return true;
    }
    let name = name.trim_end_matches(['.', ' ']);
    ["-journal", "-wal", "-shm"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
        || temporaries::parse_temp_name(name).is_some()
}

fn refuse_wal_sidecars(path: &Path) -> Result<(), StorageError> {
    for suffix in ["-wal", "-shm"] {
        if exists(&sidecar(path, suffix))? {
            return Err(StorageError::UnexpectedSidecar);
        }
    }
    Ok(())
}

/// Keeps this process's own file handles away from its SQLite locks.
///
/// On Unix, closing any handle to a file drops every POSIX lock the process
/// holds on that file, including the locks of SQLite connections in other
/// threads. Transactions hold this gate shared, and [`read_header`] holds it
/// exclusively, so a header is never read while a transaction is open.
static HEADER_GATE: RwLock<()> = RwLock::new(());

/// Held for as long as a transaction may own a SQLite lock. Never take it
/// twice in one thread, and never call [`read_header`] while holding it.
fn transaction_gate() -> RwLockReadGuard<'static, ()> {
    HEADER_GATE.read().unwrap_or_else(PoisonError::into_inner)
}

/// Read the first 100 bytes and the length from one handle. A short file
/// yields a shorter header, which the preflight reports as truncated.
/// The caller must not hold a transaction; see [`HEADER_GATE`].
fn read_header(path: &Path) -> Result<(Vec<u8>, u64), StorageError> {
    let _gate = HEADER_GATE.write().unwrap_or_else(PoisonError::into_inner);
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(StorageError::WrongFormat);
    }
    let mut header = Vec::with_capacity(100);
    (&file).take(100).read_to_end(&mut header)?;
    Ok((header, metadata.len()))
}

/// Reject WAL-mode headers before SQLite opens the file, because a
/// read-write WAL open creates sidecars and can change the file.
fn check_rollback_header(header: &[u8]) -> Result<(), StorageError> {
    if header.len() < 100 {
        return Err(StorageError::Format(FormatError::Truncated));
    }
    if !header.starts_with(b"SQLite format 3\0") {
        return Err(StorageError::WrongFormat);
    }
    if header[18..20] != [1, 1] {
        return Err(StorageError::Format(FormatError::InvalidSnapshot));
    }
    Ok(())
}

/// A temporary sibling file that is removed, with its journal, unless it
/// was published.
struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn new(target: &Path) -> Result<Self, StorageError> {
        let parent = match target.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let name = target
            .file_name()
            .ok_or(StorageError::Io(io::ErrorKind::InvalidInput))?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.subsec_nanos());
        for _ in 0..TEMP_ATTEMPTS {
            let count = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(temporaries::temp_name(
                name,
                std::process::id(),
                nanos,
                count,
            ));
            if exists(&sidecar(&path, "-journal"))? {
                continue;
            }
            match owner_only_new().open(&path) {
                Ok(_) => return Ok(Self { path }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(StorageError::AlreadyExists)
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// Require a closed, journal-free file and flush it to stable storage.
    fn seal(&self) -> Result<(), StorageError> {
        if exists(&sidecar(&self.path, "-journal"))? {
            return Err(StorageError::Sqlite(ffi::SQLITE_IOERR));
        }
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)?
            .sync_all()?;
        Ok(())
    }

    /// Publish the file at `target` without replacing anything, then remove
    /// the temporary name.
    fn publish(self, target: &Path) -> Result<(), StorageError> {
        refuse_existing(target)?;
        let result = publish_new(&self.path, target);
        // Remove the temporary name through the drop guard either way.
        drop(self);
        result
    }
}

/// Make `temp` available at `destination` without ever replacing an
/// existing file, then flush the parent directory where supported.
///
/// A hard link is tried first. If the file system does not support links,
/// the bytes are copied into a newly created destination, flushed, and read
/// back for comparison. A destination this function created is removed
/// again if any later step fails. The caller removes `temp`.
///
/// If flushing the parent directory fails, the published destination is
/// removed again before the error is returned, provided it is still the file
/// this call published. Nobody else has been told about the new path yet, so
/// nobody else can rely on it; a file that was swapped in meanwhile is left
/// alone.
fn publish_new(temp: &Path, destination: &Path) -> Result<(), StorageError> {
    let linked = if HARD_LINKS_DISABLED.with(Cell::get) {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    } else {
        // Take the identity first, so nothing can fail between publishing
        // and knowing what to remove.
        let identity = Published::of(&File::open(temp)?)?;
        fs::hard_link(temp, destination).map(|()| identity)
    };
    let published = match linked {
        Ok(identity) => identity,
        Err(error) if links_unsupported(&error, destination) => copy_new(temp, destination)?,
        Err(error) => return Err(error.into()),
    };
    let synced = if PARENT_SYNC_FAILS.with(Cell::get) {
        Err(StorageError::Io(io::ErrorKind::Other))
    } else {
        sync_parent(destination)
    };
    if let Err(error) = synced {
        if published.is_at(temp, destination) {
            let _ = fs::remove_file(destination);
        }
        return Err(error);
    }
    Ok(())
}

/// The identity of a file this call published, used to remove it again only
/// if the destination still names that file.
#[derive(Debug)]
struct Published {
    #[cfg(unix)]
    id: (u64, u64),
}

impl Published {
    #[cfg(unix)]
    fn of(file: &File) -> Result<Self, StorageError> {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        Ok(Self {
            id: (metadata.dev(), metadata.ino()),
        })
    }

    #[cfg(not(unix))]
    #[allow(clippy::unnecessary_wraps)]
    fn of(_file: &File) -> Result<Self, StorageError> {
        Ok(Self {})
    }

    /// Whether `destination` is still the published file. On Unix the device
    /// and inode must match. Elsewhere the standard library exposes no file
    /// identity, so the destination must be a regular file with the same
    /// bytes as `temp`.
    #[cfg(unix)]
    fn is_at(&self, _temp: &Path, destination: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(destination)
            .is_ok_and(|metadata| metadata.is_file() && (metadata.dev(), metadata.ino()) == self.id)
    }

    #[cfg(not(unix))]
    fn is_at(&self, temp: &Path, destination: &Path) -> bool {
        fs::symlink_metadata(destination).is_ok_and(|metadata| metadata.is_file())
            && matches!(same_contents(temp, destination), Ok(true))
    }
}

/// Whether a failed hard link means the file system cannot link, rather than
/// that the destination exists or another failure occurred.
fn links_unsupported(error: &io::Error, destination: &Path) -> bool {
    if error.kind() == io::ErrorKind::AlreadyExists {
        return false;
    }
    if error.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    let Some(code) = error.raw_os_error() else {
        return false;
    };
    link_unsupported_code(code, destination)
}

#[cfg(windows)]
fn link_unsupported_code(code: i32, destination: &Path) -> bool {
    // ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, and ERROR_NOT_SAME_DEVICE.
    // FAT volumes and some redirectors report ERROR_ACCESS_DENIED instead,
    // which is only taken as such while the destination is still absent.
    match code {
        1 | 17 | 50 => true,
        5 => matches!(exists(destination), Ok(false)),
        _ => false,
    }
}

/// `EPERM`, `EXDEV`, and `EMLINK` have these values on every supported Unix.
#[cfg(unix)]
const UNIX_LINK_CODES: [i32; 3] = [1, 18, 31];

/// `EOPNOTSUPP` and `ENOTSUP`, which differ by system and, on Linux, by
/// architecture. The values follow the system headers as mirrored by the
/// `libc` crate.
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "mips",
        target_arch = "mips32r6",
        target_arch = "mips64",
        target_arch = "mips64r6"
    )
))]
const UNIX_UNSUPPORTED_CODES: &[i32] = &[122];
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "sparc", target_arch = "sparc64")
))]
const UNIX_UNSUPPORTED_CODES: &[i32] = &[45];
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "mips",
        target_arch = "mips32r6",
        target_arch = "mips64",
        target_arch = "mips64r6",
        target_arch = "sparc",
        target_arch = "sparc64"
    ))
))]
const UNIX_UNSUPPORTED_CODES: &[i32] = &[95];
#[cfg(target_vendor = "apple")]
const UNIX_UNSUPPORTED_CODES: &[i32] = &[45, 102];
#[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
const UNIX_UNSUPPORTED_CODES: &[i32] = &[45];
#[cfg(target_os = "netbsd")]
const UNIX_UNSUPPORTED_CODES: &[i32] = &[45, 86];
#[cfg(target_os = "openbsd")]
const UNIX_UNSUPPORTED_CODES: &[i32] = &[45, 91];
/// Other Unix systems rely on the error kind for an unsupported operation.
#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))
))]
const UNIX_UNSUPPORTED_CODES: &[i32] = &[];

#[cfg(unix)]
fn link_unsupported_code(code: i32, _destination: &Path) -> bool {
    UNIX_LINK_CODES.contains(&code) || UNIX_UNSUPPORTED_CODES.contains(&code)
}

#[cfg(not(any(unix, windows)))]
fn link_unsupported_code(_code: i32, _destination: &Path) -> bool {
    false
}

/// Options that create a new file and never open an existing one. On Unix the
/// file is readable and writable only by its owner from the moment it exists;
/// SQLite gives its journal the same permissions, and a hard link keeps them.
/// On Windows the file inherits the access control list of its directory.
fn owner_only_new() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Copy `temp` into a destination that this call creates, flush it, and
/// compare it with `temp`. The destination is removed on any failure.
///
/// The standard library has no rename that refuses to replace an existing
/// file (`fs::rename` replaces on every platform), so the copy is written in
/// place. The SQLite header is written last: until then the file starts with
/// zero bytes or is shorter than a header, and an interrupted copy is rejected
/// as [`StorageError::WrongFormat`] or as truncated instead of being read as a
/// vault.
fn copy_new(temp: &Path, destination: &Path) -> Result<Published, StorageError> {
    let file = owner_only_new().open(destination)?;
    let result = Published::of(&file).and_then(|published| {
        write_and_compare(temp, file, destination)?;
        Ok(published)
    });
    if result.is_err() {
        let _ = fs::remove_file(destination);
    }
    result
}

fn write_and_compare(temp: &Path, mut file: File, destination: &Path) -> Result<(), StorageError> {
    let mut source = File::open(temp)?;
    let header = copy_body(&mut source, &mut file)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&header)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);
    if same_contents(temp, destination)? {
        Ok(())
    } else {
        Err(StorageError::Io(io::ErrorKind::InvalidData))
    }
}

/// Copy everything after the 100-byte SQLite header from `source` into
/// `file` at the same offsets and flush it. Returns the header, which the
/// caller writes last.
fn copy_body(source: &mut File, file: &mut File) -> Result<Vec<u8>, StorageError> {
    let mut header = vec![0; SQLITE_HEADER_BYTES];
    let read = read_full(source, &mut header)?;
    header.truncate(read);
    file.seek(SeekFrom::Start(u64::try_from(read).unwrap_or(u64::MAX)))?;
    io::copy(source, file)?;
    file.flush()?;
    file.sync_all()?;
    Ok(header)
}

/// Compare two files byte for byte in bounded chunks.
fn same_contents(a: &Path, b: &Path) -> Result<bool, StorageError> {
    let mut a = File::open(a)?;
    let mut b = File::open(b)?;
    if a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let mut left = vec![0; COMPARE_CHUNK];
    let mut right = vec![0; COMPARE_CHUNK];
    loop {
        let read = read_full(&mut a, &mut left)?;
        if read_full(&mut b, &mut right)? != read || left[..read] != right[..read] {
            return Ok(false);
        }
        if read == 0 {
            return Ok(true);
        }
    }
}

/// Fill `buffer` as far as the file allows and return the bytes read.
fn read_full(file: &mut File, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(sidecar(&self.path, "-journal"));
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> Result<(), StorageError> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> Result<(), StorageError> {
    // The standard library cannot flush a directory on Windows. NTFS journals
    // the new directory entry; on FAT and exFAT the entry may reach the disk
    // after this call returns, although the file contents were flushed.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_schema_has_exactly_the_three_tables() {
        let entries = canonical_schema(&schema_script()).unwrap();
        let tables: Vec<&str> = entries
            .iter()
            .filter(|entry| entry.0 == "table")
            .map(|entry| entry.1.as_str())
            .collect();
        assert_eq!(tables, ["passphrase_slot", "vault_header", "vault_record"]);
        // WITHOUT ROWID primary keys are the table b-trees themselves, so any
        // other entry must be an implicit index without SQL.
        for (kind, name, _, _, sql) in &entries {
            if kind != "table" {
                assert_eq!(kind, "index");
                assert!(name.starts_with("sqlite_autoindex_"), "{name}");
                assert!(sql.is_none());
            }
        }
    }

    #[test]
    fn commits_are_flushed_with_their_directory() {
        let conn = Connection::open_in_memory().unwrap();
        configure(&conn).unwrap();
        for (name, expected) in [("synchronous", 3), ("fullfsync", 1)] {
            let value: i64 = conn
                .pragma_query_value(None, name, |row| row.get(0))
                .unwrap();
            assert_eq!(value, expected, "{name}");
        }
    }

    /// On Unix, reading a header while a transaction is open in the same
    /// process would silently drop the transaction's locks.
    #[test]
    fn a_header_is_not_read_while_a_transaction_is_open() {
        let dir = scratch("header-gate");
        let path = dir.join("synthetic.sqlite");
        fs::write(&path, b"synthetic header").unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        let gate = transaction_gate();
        let reader = std::thread::spawn(move || {
            sender
                .send(read_header(&path).map(|(bytes, _)| bytes))
                .unwrap();
        });
        assert!(receiver.recv_timeout(Duration::from_millis(200)).is_err());
        drop(gate);
        let bytes = receiver.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(bytes.unwrap(), b"synthetic header");
        reader.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    /// Run `operation` on another thread while a header read is in progress,
    /// call `during`, and return the result, which must come only afterwards.
    fn waits_for_header_read<R: Send + 'static>(
        operation: impl FnOnce() -> R + Send + 'static,
        during: impl FnOnce(),
    ) -> R {
        let (started, running) = std::sync::mpsc::channel();
        let (sender, receiver) = std::sync::mpsc::channel();
        let gate = HEADER_GATE.write().unwrap_or_else(PoisonError::into_inner);
        let worker = std::thread::spawn(move || {
            started.send(()).unwrap();
            sender.send(operation()).unwrap();
        });
        running.recv().unwrap();
        let early = receiver.recv_timeout(Duration::from_millis(500)).is_ok();
        if !early {
            during();
        }
        drop(gate);
        assert!(!early, "the operation did not wait");
        let result = receiver.recv_timeout(Duration::from_secs(30)).unwrap();
        worker.join().unwrap();
        result
    }

    #[test]
    fn no_transaction_starts_while_a_header_is_read() {
        let dir = scratch("transaction-gate");
        let path = dir.join("vault.lvault");
        let snapshot = synthetic_snapshot();
        let store = VaultStore::create(&path, &snapshot).unwrap();

        let (store, loaded) = waits_for_header_read(
            move || {
                let loaded = store.load();
                (store, loaded)
            },
            || {},
        );
        let base = loaded.unwrap();

        let mut next = base.clone();
        next.records.clear();
        let mut store = store;
        let (store, committed) = waits_for_header_read(
            move || {
                let committed = store.commit(&base, &next);
                (store, committed)
            },
            || {},
        );
        committed.unwrap();

        let conn = open_connection(&path, false).unwrap();
        waits_for_header_read(move || verify_schema(&conn), || {}).unwrap();

        // A backup also reads the header of its copy, so waiting alone would
        // not show that the copy itself waits: its file must still be empty.
        let copy = dir.join("copy.lvault");
        let destination = copy.clone();
        waits_for_header_read(
            move || store.backup_to(&destination),
            || {
                let temporary: Vec<u64> = fs::read_dir(&dir)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .filter(|entry| entry.extension().is_some_and(|name| name == "tmp"))
                    .map(|entry| fs::metadata(entry).unwrap().len())
                    .collect();
                assert_eq!(temporary, [0]);
            },
        )
        .unwrap();
        assert!(copy.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    /// Count the repeated header checks of `check`, and write `repair` over
    /// `path` before the last one permitted.
    fn retries(path: &Path, repair: Option<Vec<u8>>, check: impl FnOnce()) -> u32 {
        let count = std::rc::Rc::new(Cell::new(0));
        let seen = std::rc::Rc::clone(&count);
        let path = path.to_path_buf();
        let hook: RetryHook = Box::new(move || {
            seen.set(seen.get() + 1);
            if let Some(bytes) = &repair
                && seen.get() + 1 == PREFLIGHT_ATTEMPTS
            {
                fs::write(&path, bytes).unwrap();
            }
        });
        BEFORE_RETRY.set(Some(hook));
        check();
        BEFORE_RETRY.set(None);
        count.get()
    }

    /// Another process may be caught halfway through a commit.
    #[test]
    fn a_header_that_does_not_match_yet_is_read_again() {
        let dir = scratch("header-retry");
        let path = dir.join("vault.lvault");
        drop(VaultStore::create(&path, &synthetic_snapshot()).unwrap());
        let whole = fs::read(&path).unwrap();
        let half = &whole[..whole.len() - 4096];
        let invalid = StorageError::Format(FormatError::InvalidSnapshot);

        // `verify` reads the header through its own path, so the connection
        // can stay on the good file.
        let conn = open_connection(&path, false).unwrap();
        let other = dir.join("other.lvault");
        for repaired in [true, false] {
            let expected = if repaired { Ok(()) } else { Err(invalid) };
            let repair = repaired.then(|| whole.clone());
            fs::write(&other, half).unwrap();
            let count = retries(&other, repair.clone(), || {
                assert_eq!(verify(&conn, &other), expected);
            });
            assert_eq!(count, PREFLIGHT_ATTEMPTS - 1);

            // The check before SQLite opens the file repeats as well.
            fs::write(&other, half).unwrap();
            let count = retries(&other, repair, || {
                assert_eq!(VaultStore::open(&other).map(drop), expected);
            });
            assert_eq!(count, PREFLIGHT_ATTEMPTS - 1);
        }
        drop(conn);
        fs::remove_dir_all(dir).unwrap();
    }

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("vault-storage-unit-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn only_link_support_failures_fall_back() {
        let absent = Path::new("synthetic-absent-destination.lvault");
        let existing = io::Error::from(io::ErrorKind::AlreadyExists);
        assert!(!links_unsupported(&existing, absent));
        let unsupported = io::Error::from(io::ErrorKind::Unsupported);
        assert!(links_unsupported(&unsupported, absent));
        let other = io::Error::from(io::ErrorKind::InvalidInput);
        assert!(!links_unsupported(&other, absent));
        #[cfg(windows)]
        {
            for code in [1, 17, 50] {
                assert!(links_unsupported(
                    &io::Error::from_raw_os_error(code),
                    absent
                ));
            }
            // ERROR_ACCESS_DENIED falls back only while the destination is
            // absent; ERROR_ALREADY_EXISTS and ERROR_DISK_FULL never do.
            assert!(links_unsupported(&io::Error::from_raw_os_error(5), absent));
            let dir = scratch("classify");
            let present = dir.join("present.lvault");
            fs::write(&present, b"synthetic").unwrap();
            assert!(!links_unsupported(
                &io::Error::from_raw_os_error(5),
                &present
            ));
            fs::remove_dir_all(&dir).unwrap();
            for code in [183, 112] {
                assert!(!links_unsupported(
                    &io::Error::from_raw_os_error(code),
                    absent
                ));
            }
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            for code in [1, 18, 31, 95] {
                assert!(links_unsupported(
                    &io::Error::from_raw_os_error(code),
                    absent
                ));
            }
            // EEXIST, ENOSPC, and EACCES never fall back.
            for code in [17, 28, 13] {
                assert!(!links_unsupported(
                    &io::Error::from_raw_os_error(code),
                    absent
                ));
            }
        }
    }

    #[test]
    fn copy_fallback_never_replaces_and_cleans_up() {
        let dir = scratch("copy");
        let temp = dir.join("temp.bin");
        let bytes: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&temp, &bytes).unwrap();

        let destination = dir.join("copy.bin");
        copy_new(&temp, &destination).unwrap();
        assert_eq!(fs::read(&destination).unwrap(), bytes);
        assert!(same_contents(&temp, &destination).unwrap());

        // An existing destination is refused and kept.
        let occupied = dir.join("occupied.bin");
        fs::write(&occupied, b"synthetic unrelated file").unwrap();
        assert_eq!(
            copy_new(&temp, &occupied).unwrap_err(),
            StorageError::AlreadyExists
        );
        assert_eq!(fs::read(&occupied).unwrap(), b"synthetic unrelated file");

        // A failure after the destination was created removes it.
        let partial = dir.join("partial.bin");
        assert_eq!(
            copy_new(&dir.join("missing.bin"), &partial).unwrap_err(),
            StorageError::NotFound
        );
        assert!(!partial.exists());

        // Differing contents of equal length are detected.
        let mut changed = bytes.clone();
        changed[150_000] ^= 1;
        let other = dir.join("other.bin");
        fs::write(&other, &changed).unwrap();
        assert!(!same_contents(&temp, &other).unwrap());
        fs::write(&other, &bytes[..1000]).unwrap();
        assert!(!same_contents(&temp, &other).unwrap());
        fs::remove_dir_all(&dir).unwrap();
    }

    fn synthetic_snapshot() -> VaultSnapshot {
        let staged = vault_core::UnlockedVault::create(
            b"synthetic unit passphrase 2e8a",
            vault_core::KdfProfile::V1_MINIMUM,
        )
        .unwrap();
        staged
            .session
            .insert_record(&staged.snapshot, b"synthetic unit record")
            .unwrap()
            .1
            .snapshot
    }

    #[test]
    fn failed_load_back_removes_the_published_vault() {
        let dir = scratch("load-back");
        let path = dir.join("vault.lvault");
        let snapshot = synthetic_snapshot();
        drop(VaultStore::create(&path, &snapshot).unwrap());

        // A matching snapshot keeps the file.
        drop(VaultStore::open_published_or_remove(&path, &snapshot).unwrap());
        assert!(path.exists());

        // A mismatch, as if the published file did not hold the snapshot,
        // removes the file this call published.
        let mut other = snapshot.clone();
        other.records.clear();
        assert_eq!(
            VaultStore::open_published_or_remove(&path, &other).unwrap_err(),
            StorageError::Format(FormatError::InvalidSnapshot)
        );
        assert!(!path.exists());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn publishing_never_replaces_an_existing_destination() {
        let dir = scratch("publish-new");
        let temp = dir.join("temp.bin");
        let occupied = dir.join("occupied.bin");
        fs::write(&temp, b"synthetic new contents").unwrap();
        fs::write(&occupied, b"synthetic unrelated file").unwrap();

        // A hard link that finds the destination reports it without falling
        // back to the copy.
        assert_eq!(
            publish_new(&temp, &occupied).unwrap_err(),
            StorageError::AlreadyExists
        );
        assert_eq!(fs::read(&occupied).unwrap(), b"synthetic unrelated file");

        // The copy fallback refuses it too and leaves it in place.
        set_hard_links_disabled_for_tests(true);
        let refused = publish_new(&temp, &occupied);
        let fresh = dir.join("fresh.bin");
        let copied = publish_new(&temp, &fresh);
        set_hard_links_disabled_for_tests(false);
        assert_eq!(refused.unwrap_err(), StorageError::AlreadyExists);
        assert_eq!(fs::read(&occupied).unwrap(), b"synthetic unrelated file");
        copied.unwrap();
        assert_eq!(fs::read(&fresh).unwrap(), b"synthetic new contents");
        fs::remove_file(&fresh).unwrap();
        fs::remove_file(&temp).unwrap();

        // A refused publish removes the temporary file.
        let staged = TempFile::new(&occupied).unwrap();
        fs::write(staged.path(), b"synthetic staged contents").unwrap();
        set_hard_links_disabled_for_tests(true);
        let result = staged.publish(&occupied);
        set_hard_links_disabled_for_tests(false);
        assert_eq!(result.unwrap_err(), StorageError::AlreadyExists);
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["occupied.bin"]);
        assert_eq!(fs::read(&occupied).unwrap(), b"synthetic unrelated file");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn interrupted_copy_is_rejected_as_not_a_vault() {
        let dir = scratch("partial-copy");
        let path = dir.join("vault.lvault");
        drop(VaultStore::create(&path, &synthetic_snapshot()).unwrap());
        let bytes = fs::read(&path).unwrap();

        // A crash after the body was copied and before the header was
        // written leaves a full-length file that starts with zero bytes.
        let partial = dir.join("partial.lvault");
        let mut file = owner_only_new().open(&partial).unwrap();
        let header = copy_body(&mut File::open(&path).unwrap(), &mut file).unwrap();
        drop(file);
        assert_eq!(header, bytes[..SQLITE_HEADER_BYTES]);
        let copied = fs::read(&partial).unwrap();
        assert_eq!(copied.len(), bytes.len());
        assert!(copied[..SQLITE_HEADER_BYTES].iter().all(|&b| b == 0));
        assert_eq!(copied[SQLITE_HEADER_BYTES..], bytes[SQLITE_HEADER_BYTES..]);
        assert_eq!(
            VaultStore::open(&partial).unwrap_err(),
            StorageError::WrongFormat
        );
        assert_eq!(
            VaultStore::open_untrusted_snapshot(&partial).unwrap_err(),
            StorageError::WrongFormat
        );

        // A crash before the body was complete leaves an even shorter file.
        let short = dir.join("short.lvault");
        let mut zeroed = vec![0; bytes.len() / 2];
        zeroed[SQLITE_HEADER_BYTES..].copy_from_slice(&bytes[SQLITE_HEADER_BYTES..bytes.len() / 2]);
        fs::write(&short, &zeroed).unwrap();
        assert_eq!(
            VaultStore::open(&short).unwrap_err(),
            StorageError::WrongFormat
        );
        // A crash right after the exclusive create leaves an empty file.
        let empty = dir.join("empty.lvault");
        drop(owner_only_new().open(&empty).unwrap());
        for result in [
            VaultStore::open(&empty),
            VaultStore::open_untrusted_snapshot(&empty),
        ] {
            assert_eq!(
                result.unwrap_err(),
                StorageError::Format(FormatError::Truncated)
            );
        }
        assert!(VaultStore::open(&path).is_ok());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn crash_leftovers_are_listed_and_removable() {
        let dir = scratch("leftovers");
        let target = dir.join("vault.lvault");
        let temp = TempFile::new(&target).unwrap();
        let leftover = temp.path().to_path_buf();
        // As if the process died before the drop guard ran.
        std::mem::forget(temp);
        let journal = sidecar(&leftover, "-journal");
        fs::write(&journal, b"synthetic journal").unwrap();
        let name = leftover.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with(".vault.lvault.lvault-tmp-"), "{name}");
        assert!(name.ends_with(".tmp"), "{name}");

        let both = vec![leftover.clone(), journal.clone()];
        assert_eq!(
            VaultStore::stale_temporaries(&dir, Duration::ZERO).unwrap(),
            both
        );
        assert_eq!(
            VaultStore::stale_temporaries(&target, Duration::ZERO).unwrap(),
            both
        );
        assert!(
            VaultStore::stale_temporaries(&dir.join("other.lvault"), Duration::ZERO)
                .unwrap()
                .is_empty()
        );
        // Fresh files are not stale under the default age.
        assert!(
            VaultStore::stale_temporaries(&dir, STALE_TEMPORARY_MIN_AGE)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            VaultStore::remove_stale_temporary(&leftover, STALE_TEMPORARY_MIN_AGE).unwrap_err(),
            StorageError::Busy
        );
        for path in &both {
            VaultStore::remove_stale_temporary(path, Duration::ZERO).unwrap();
        }
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn errors_display_without_data() {
        assert_eq!(
            StorageError::Sqlite(ffi::SQLITE_CORRUPT).to_string(),
            "SQLite error code 11"
        );
        let error = StorageError::from(rusqlite::Error::SqliteFailure(
            ffi::Error::new(ffi::SQLITE_BUSY),
            Some("synthetic message".into()),
        ));
        assert_eq!(error, StorageError::Busy);
        assert!(!error.to_string().contains("synthetic"));
    }
}
