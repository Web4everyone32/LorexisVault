//! The agent state file: exact schema, locking, and interrupted writes.
//! All contents are synthetic.

mod common;

use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use common::{TestDir, fixture};
use rusqlite::Connection;
use vault_format::FormatError;
use vault_format::v1::{AgentStateId, VaultId};
use vault_storage::{
    AgentStateFile, AgentStateRow, MAX_AGENT_STATE_BYTES, StorageError, VaultStore,
};

const CHILD_ENV: &str = "LVAULT_AGENT_STATE_INTERRUPTED_CHILD";

fn row() -> AgentStateRow {
    AgentStateRow {
        vault_id: VaultId::new([1; 16]).unwrap(),
        state_id: AgentStateId::new([2; 16]).unwrap(),
        disable_requested: false,
        sealed_state: vec![0xab; 5000],
    }
}

fn created(dir: &TestDir) -> AgentStateFile {
    let file = AgentStateFile::at(&dir.join("agents.lvagent"));
    file.create(&row()).unwrap();
    file
}

fn read(file: &AgentStateFile) -> Result<AgentStateRow, StorageError> {
    file.update(|row| Ok((None, row.clone())))
}

#[test]
fn a_row_round_trips_and_updates_clear_the_disable_request() {
    let dir = TestDir::new("agent-round-trip");
    let file = created(&dir);
    assert_eq!(dir.files(), ["agents.lvagent"]);
    assert_eq!(read(&file), Ok(row()));

    file.request_disable().unwrap();
    let requested = read(&file).unwrap();
    assert!(requested.disable_requested);
    assert_eq!(requested.sealed_state, row().sealed_state);

    let value = file.update(|seen| {
        assert!(seen.disable_requested);
        Ok::<_, StorageError>((Some(vec![7; 9]), 42))
    });
    assert_eq!(value, Ok(42));
    let stored = read(&file).unwrap();
    assert!(!stored.disable_requested);
    assert_eq!(stored.sealed_state, vec![7; 9]);
    assert_eq!(dir.files(), ["agents.lvagent"]);
}

#[test]
fn failures_store_nothing() {
    let dir = TestDir::new("agent-failures");
    let file = created(&dir);
    assert_eq!(
        file.update(|_| Err::<(Option<Vec<u8>>, ()), _>(StorageError::Conflict)),
        Err(StorageError::Conflict)
    );
    for (sealed, expected) in [
        (vec![0; MAX_AGENT_STATE_BYTES + 1], StorageError::TooLarge),
        (Vec::new(), StorageError::Format(FormatError::Truncated)),
    ] {
        assert_eq!(
            file.update(|_| Ok((Some(sealed.clone()), ()))),
            Err(expected)
        );
    }
    assert_eq!(read(&file), Ok(row()));
    // The largest state fits.
    file.update(|_| Ok::<_, StorageError>((Some(vec![1; MAX_AGENT_STATE_BYTES]), ())))
        .unwrap();
    assert_eq!(
        read(&file).unwrap().sealed_state.len(),
        MAX_AGENT_STATE_BYTES
    );
}

#[test]
fn create_never_replaces_and_nothing_is_created_implicitly() {
    let dir = TestDir::new("agent-create");
    let missing = AgentStateFile::at(&dir.join("missing.lvagent"));
    assert_eq!(read(&missing), Err(StorageError::NotFound));
    assert_eq!(missing.request_disable(), Err(StorageError::NotFound));
    assert!(dir.files().is_empty());

    let file = created(&dir);
    let mut other = row();
    other.sealed_state = vec![1];
    assert_eq!(file.create(&other), Err(StorageError::AlreadyExists));
    assert_eq!(read(&file), Ok(row()));
}

#[test]
fn a_held_lock_blocks_updates_and_delays_a_disable_request() {
    let dir = TestDir::new("agent-busy");
    let file = created(&dir);
    let holder = Connection::open(file.path()).unwrap();
    holder.execute_batch("BEGIN IMMEDIATE").unwrap();
    // A disable request outlasts the busy timeout that ends other operations.
    let disable = {
        let file = file.clone();
        std::thread::spawn(move || file.request_disable())
    };
    assert_eq!(read(&file), Err(StorageError::Busy));
    assert!(!disable.is_finished());
    holder.execute_batch("ROLLBACK").unwrap();
    assert_eq!(disable.join().unwrap(), Ok(()));
    assert!(read(&file).unwrap().disable_requested);
}

#[test]
fn files_outside_the_profile_are_rejected() {
    let dir = TestDir::new("agent-profile");
    for (index, (sql, expected)) in [
        ("PRAGMA application_id = 1", StorageError::WrongFormat),
        ("PRAGMA user_version = 2", StorageError::UnsupportedVersion),
        ("CREATE TABLE extra (a)", StorageError::InvalidSchema),
        (
            "CREATE TRIGGER t AFTER UPDATE ON agent_state BEGIN SELECT 1; END",
            StorageError::InvalidSchema,
        ),
        (
            "ALTER TABLE agent_state ADD COLUMN extra INTEGER",
            StorageError::InvalidSchema,
        ),
        (
            "DELETE FROM agent_state",
            StorageError::Format(FormatError::InvalidSnapshot),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let file = AgentStateFile::at(&dir.join(&format!("{index}.lvagent")));
        file.create(&row()).unwrap();
        Connection::open(file.path())
            .unwrap()
            .execute_batch(sql)
            .unwrap();
        assert_eq!(read(&file), Err(expected), "{sql}");
        assert_eq!(file.request_disable(), Err(expected), "{sql}");
    }

    let text = AgentStateFile::at(&dir.join("text.lvagent"));
    fs::write(text.path(), vec![b'x'; 8192]).unwrap();
    assert_eq!(read(&text), Err(StorageError::WrongFormat));
}

#[test]
fn vaults_and_agent_state_are_not_interchangeable() {
    let dir = TestDir::new("agent-vault");
    let vault = dir.join("vault.lvault");
    drop(VaultStore::create(&vault, &fixture().snapshot).unwrap());
    let before = fs::read(&vault).unwrap();
    let as_state = AgentStateFile::at(&vault);
    assert_eq!(read(&as_state), Err(StorageError::WrongFormat));
    assert_eq!(as_state.request_disable(), Err(StorageError::WrongFormat));
    assert_eq!(fs::read(&vault).unwrap(), before);

    let file = created(&dir);
    assert_eq!(
        VaultStore::open(file.path()).err(),
        Some(StorageError::WrongFormat)
    );
}

/// Child side: write a large state that spills into the main file, then die
/// without committing.
fn interrupted_writer(path: &Path) -> ! {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = DELETE;
         PRAGMA synchronous = FULL;
         PRAGMA cache_size = 1;
         PRAGMA cache_spill = ON;
         BEGIN IMMEDIATE;
         UPDATE agent_state SET sealed_state = randomblob(1048576), disable_requested = 1;",
    )
    .unwrap();
    std::process::abort();
}

#[test]
fn an_interrupted_write_is_rolled_back() {
    if let Some(path) = env::var_os(CHILD_ENV) {
        interrupted_writer(Path::new(&path));
    }
    let dir = TestDir::new("agent-interrupted");
    let file = created(&dir);
    let status = Command::new(env::current_exe().unwrap())
        .args(["--exact", "an_interrupted_write_is_rolled_back"])
        .env(CHILD_ENV, file.path())
        .output()
        .unwrap()
        .status;
    assert!(!status.success());
    assert!(
        dir.files().contains(&"agents.lvagent-journal".to_owned()),
        "the writer leaves a hot journal"
    );
    assert_eq!(read(&file), Ok(row()));
    assert_eq!(dir.files(), ["agents.lvagent"]);
}
