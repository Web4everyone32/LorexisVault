//! The agent authorization state file: one row of opaque sealed state.
//!
//! This is a separate SQLite file next to the vault, not part of it. Like the
//! rest of this crate it never receives a key: `vault-agent-store` seals and
//! authenticates the state. See ADR 0010.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use vault_format::FormatError;
use vault_format::v1::{AgentStateId, VaultId};

use crate::{
    PAGE_SIZE, SchemaEntry, StorageError, TempFile, canonical_schema, close, fixed,
    open_connection, refuse_existing, refuse_wal_sidecars, schema_entries,
};

const SCHEMA: &str = include_str!("../schema/agent_state.sql");
/// ASCII `LVAS`.
const APPLICATION_ID: i64 = 0x4c56_4153;
const USER_VERSION: i64 = 1;

/// How long the user's own operations wait for the lock. SQLite's lock is not
/// fair, and the agents to be stopped may be the ones holding it.
const PATIENT_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_ATTEMPTS: u32 = 6;

/// Largest sealed state object.
pub const MAX_AGENT_STATE_BYTES: usize = 1024 * 1024;

/// The single row of an agent state file. Nothing in it is authenticated by
/// this crate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentStateRow {
    /// The vault the state belongs to.
    pub vault_id: VaultId,
    /// The random identifier given to this file when it was created.
    pub state_id: AgentStateId,
    /// Whether the user asked to disable agents without unlocking the vault.
    pub disable_requested: bool,
    /// The sealed state object.
    pub sealed_state: Vec<u8>,
}

/// An agent state file, by path.
///
/// Every operation opens the file, takes SQLite's write lock before reading,
/// checks the identity, version, and exact schema, and closes the file. No
/// connection is kept, so a process cannot go on using a file that was deleted
/// or replaced.
///
/// The file is only ever read through SQLite here. On Unix, closing any other
/// handle to it would drop the locks this process holds.
///
/// Every process must name the file by the same path. SQLite finds a crashed
/// writer's journal by name, so a hard link or symbolic link could miss it.
#[derive(Clone, Debug)]
pub struct AgentStateFile {
    path: PathBuf,
}

impl AgentStateFile {
    /// Names a state file. Nothing is opened or created.
    #[must_use]
    pub fn at(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
        }
    }

    /// The path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Creates the file holding `row`, published complete and without
    /// replacing anything, like [`VaultStore::create`](crate::VaultStore::create).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::AlreadyExists`] if the path or a journal
    /// sidecar exists, [`StorageError::TooLarge`] for an oversized state, and
    /// I/O or SQLite errors otherwise.
    pub fn create(&self, row: &AgentStateRow) -> Result<(), StorageError> {
        check_len(&row.sealed_state)?;
        refuse_existing(&self.path)?;
        let temp = TempFile::new(&self.path)?;
        {
            let mut conn = open_connection(temp.path(), false)?;
            make_durable(&conn)?;
            conn.execute_batch(&script())?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT INTO agent_state \
                 (singleton, vault_id, state_id, disable_requested, sealed_state) \
                 VALUES (1, ?1, ?2, ?3, ?4)",
                params![
                    row.vault_id.as_bytes(),
                    row.state_id.as_bytes(),
                    row.disable_requested,
                    &row.sealed_state
                ],
            )?;
            tx.commit()?;
            close(conn)?;
        }
        temp.seal()?;
        temp.publish(&self.path)
    }

    /// Runs `change` on the stored row under the exclusive write lock.
    ///
    /// If it returns a new sealed state, that state replaces the stored one
    /// and the disable request is cleared, so `change` must already have
    /// applied the request. Its value is returned only after the commit
    /// succeeded. If `change` or any step fails, nothing is stored, except
    /// that a failed commit may in rare cases still have taken effect.
    ///
    /// # Errors
    ///
    /// Returns the error of `change`, [`StorageError::NotFound`] for a missing
    /// file, [`StorageError::Busy`] if the lock is unavailable,
    /// [`StorageError::WrongFormat`], [`StorageError::UnsupportedVersion`], or
    /// [`StorageError::InvalidSchema`] for a file outside the profile, and
    /// other storage errors.
    pub fn update<T, E: From<StorageError>>(
        &self,
        change: impl FnOnce(&AgentStateRow) -> Result<(Option<Vec<u8>>, T), E>,
    ) -> Result<T, E> {
        self.update_on(self.connect(false)?, change)
    }

    /// Like [`Self::update`], but waits up to about 30 seconds for the lock
    /// instead of five, so that busy agents cannot easily keep the user out.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::update`].
    pub fn update_patiently<T, E: From<StorageError>>(
        &self,
        change: impl FnOnce(&AgentStateRow) -> Result<(Option<Vec<u8>>, T), E>,
    ) -> Result<T, E> {
        self.update_on(self.connect(true)?, change)
    }

    fn update_on<T, E: From<StorageError>>(
        &self,
        mut conn: Connection,
        change: impl FnOnce(&AgentStateRow) -> Result<(Option<Vec<u8>>, T), E>,
    ) -> Result<T, E> {
        let tx = begin(&mut conn)?;
        let row = read_row(&tx)?;
        let (next, value) = change(&row)?;
        if let Some(sealed) = next {
            check_len(&sealed)?;
            let changed = tx
                .execute(
                    "UPDATE agent_state SET sealed_state = ?1, disable_requested = 0 \
                     WHERE singleton = 1",
                    params![&sealed],
                )
                .map_err(StorageError::from)?;
            if changed != 1 {
                return Err(StorageError::Format(FormatError::InvalidSnapshot).into());
            }
        }
        tx.commit().map_err(StorageError::from)?;
        Ok(value)
    }

    /// Records the user's request to disable agents. It needs no key and works
    /// whatever the sealed state holds. The next authenticated update applies
    /// it. It waits for the lock as [`Self::update_patiently`] does.
    ///
    /// # Errors
    ///
    /// Returns the storage errors of [`Self::update`].
    pub fn request_disable(&self) -> Result<(), StorageError> {
        let mut conn = self.connect(true)?;
        let tx = begin(&mut conn)?;
        let changed = tx.execute(
            "UPDATE agent_state SET disable_requested = 1 WHERE singleton = 1",
            [],
        )?;
        if changed != 1 {
            return Err(StorageError::Format(FormatError::InvalidSnapshot));
        }
        tx.commit()?;
        Ok(())
    }

    fn connect(&self, patient: bool) -> Result<Connection, StorageError> {
        refuse_wal_sidecars(&self.path)?;
        let mut attempt = 1;
        let conn = loop {
            match open_connection(&self.path, false) {
                Err(StorageError::Busy) if patient && attempt < CONNECT_ATTEMPTS => attempt += 1,
                result => break result?,
            }
        };
        if patient {
            conn.busy_timeout(PATIENT_TIMEOUT)?;
        }
        make_durable(&conn)?;
        Ok(conn)
    }
}

/// Makes a commit survive power loss before it is reported. With a rollback
/// journal the commit point is the journal's removal, and only `EXTRA` flushes
/// the directory after it; otherwise a spent use could come back.
/// `fullfsync` matters on macOS only. SQLite cannot flush directories on
/// Windows.
fn make_durable(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch("PRAGMA synchronous = EXTRA; PRAGMA fullfsync = ON;")?;
    Ok(())
}

fn check_len(sealed: &[u8]) -> Result<(), StorageError> {
    match sealed.len() {
        0 => Err(StorageError::Format(FormatError::Truncated)),
        len if len > MAX_AGENT_STATE_BYTES => Err(StorageError::TooLarge),
        _ => Ok(()),
    }
}

/// The canonical schema script with line endings normalized.
fn script() -> String {
    SCHEMA.replace("\r\n", "\n")
}

/// The exact schema, computed once so that no transaction waits for it.
fn expected_schema() -> Result<&'static [SchemaEntry], StorageError> {
    static EXPECTED: OnceLock<Vec<SchemaEntry>> = OnceLock::new();
    if let Some(entries) = EXPECTED.get() {
        return Ok(entries);
    }
    let entries = canonical_schema(&script())?;
    Ok(EXPECTED.get_or_init(|| entries))
}

/// Takes the write lock, which also recovers a hot journal, then checks the
/// file identity, version, and exact schema under it.
fn begin(conn: &mut Connection) -> Result<Transaction<'_>, StorageError> {
    let expected = expected_schema()?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let pragma = |name: &str| -> Result<i64, StorageError> {
        Ok(tx.pragma_query_value(None, name, |row| row.get(0))?)
    };
    if pragma("application_id")? != APPLICATION_ID {
        return Err(StorageError::WrongFormat);
    }
    if pragma("user_version")? != USER_VERSION {
        return Err(StorageError::UnsupportedVersion);
    }
    let mode: String = tx.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if pragma("page_size")? != PAGE_SIZE
        || !mode.eq_ignore_ascii_case("delete")
        || schema_entries(&tx)? != expected
    {
        return Err(StorageError::InvalidSchema);
    }
    Ok(tx)
}

fn read_row(conn: &Connection) -> Result<AgentStateRow, StorageError> {
    let row = conn
        .query_row(
            "SELECT vault_id, state_id, disable_requested, sealed_state \
             FROM agent_state WHERE singleton = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            },
        )
        .optional()?;
    let (vault_id, state_id, disable, sealed_state) =
        row.ok_or(StorageError::Format(FormatError::InvalidSnapshot))?;
    check_len(&sealed_state)?;
    Ok(AgentStateRow {
        vault_id: VaultId::new(fixed(vault_id)?)?,
        state_id: AgentStateId::new(fixed(state_id)?)?,
        // Anything but an exact zero counts as a request to disable.
        disable_requested: disable != 0,
        sealed_state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commits_are_flushed_with_their_directory() {
        let conn = Connection::open_in_memory().unwrap();
        crate::configure(&conn).unwrap();
        make_durable(&conn).unwrap();
        for (name, expected) in [("synchronous", 3), ("fullfsync", 1)] {
            let value: i64 = conn
                .pragma_query_value(None, name, |row| row.get(0))
                .unwrap();
            assert_eq!(value, expected, "{name}");
        }
    }
}
