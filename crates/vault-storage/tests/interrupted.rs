//! A writer process that dies before COMMIT leaves the vault at its base.
//! All passphrases and contents are synthetic.

mod common;

use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use common::{MARKER, NEW_PASSPHRASE, PASSPHRASE, PROFILE, TestDir, contains, contents, fixture};
use vault_core::UnlockedVault;
use vault_format::v1::encode_generation;
use vault_storage::VaultStore;

const CHILD_ENV: &str = "LVAULT_STORAGE_INTERRUPTED_CHILD";
const TEST_NAME: &str = "interrupted_write_is_rolled_back";

/// Child side: start a large write transaction that spills pages into the
/// main file, then die without committing or closing.
fn interrupted_writer(path: &Path) -> ! {
    // The store accepts the file before the raw writer takes over.
    drop(VaultStore::open(path).unwrap());
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = DELETE;
         PRAGMA synchronous = FULL;
         PRAGMA cache_size = 1;
         PRAGMA cache_spill = ON;
         BEGIN IMMEDIATE;
         DELETE FROM vault_record;
         UPDATE vault_header SET sealed_manifest = zeroblob(1048576) WHERE singleton = 1;
         UPDATE passphrase_slot SET salt = zeroblob(16) WHERE singleton = 1;",
    )
    .unwrap();
    for index in 1..=8_u8 {
        let mut id = [0x30_u8; 16];
        id[15] = index;
        conn.execute(
            "INSERT INTO vault_record (record_id, generation, envelope) \
             VALUES (?1, ?2, randomblob(1048576))",
            rusqlite::params![&id, &[0_u8, 0, 0, 0, 0, 0, 0, 1]],
        )
        .unwrap();
    }
    std::process::abort();
}

#[test]
fn interrupted_write_is_rolled_back() {
    if let Some(path) = env::var_os(CHILD_ENV) {
        interrupted_writer(Path::new(&path));
    }

    let dir = TestDir::new("interrupted");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    drop(VaultStore::create(&path, &fixture.snapshot).unwrap());
    let original = VaultStore::open(&path).unwrap().load().unwrap();
    let original_bytes = fs::read(&path).unwrap();

    let status = Command::new(env::current_exe().unwrap())
        .args(["--exact", TEST_NAME, "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, &path)
        .status()
        .unwrap();
    assert!(!status.success(), "the child must die before committing");

    let journal = dir.join("vault.lvault-journal");
    let journal_len = fs::metadata(&journal)
        .expect("the interrupted writer leaves a hot journal")
        .len();
    assert!(journal_len > 0);
    // The hot journal holds original pages of a vault whose records contain
    // the marker. Neither it nor the main file may expose plaintext.
    for file in [&journal, &path] {
        let bytes = fs::read(file).unwrap();
        for secret in [MARKER, PASSPHRASE] {
            assert!(!contains(&bytes, secret), "{file:?}");
        }
    }
    assert_ne!(
        fs::read(&path).unwrap(),
        original_bytes,
        "the interrupted writer spilled pages into the main file"
    );

    // An interrupted snapshot is not standalone input.
    assert!(VaultStore::open_untrusted_snapshot(&path).is_err());

    let store = VaultStore::open(&path).unwrap();
    let recovered = store.load().unwrap();
    assert_eq!(recovered, original);
    assert!(!journal.exists(), "SQLite rolled back the hot journal");
    let session = UnlockedVault::unlock(&recovered, PASSPHRASE).unwrap();
    assert_eq!(
        session
            .read_record(&recovered, &fixture.first)
            .unwrap()
            .expose_secret(),
        contents("alpha")
    );
    session.verify_all(&recovered).unwrap();
    drop(store);
    assert_eq!(dir.files(), ["vault.lvault"]);
}

const LIFECYCLE_CHILD_ENV: &str = "LVAULT_STORAGE_INTERRUPTED_LIFECYCLE_CHILD";
const LIFECYCLE_TEST_NAME: &str = "interrupted_rotation_and_passphrase_change_keep_the_base";

/// Child side: stage a rotation or passphrase change through `vault-core`,
/// write exactly the rows a commit would write inside one transaction, and
/// die before COMMIT.
fn interrupted_lifecycle_writer(mode: &str, path: &Path) -> ! {
    let base = VaultStore::open(path).unwrap().load().unwrap();
    let session = UnlockedVault::unlock(&base, PASSPHRASE).unwrap();
    let staged = match mode {
        "rotate" => session.rotate(&base, PASSPHRASE).unwrap(),
        "passphrase" => session
            .change_passphrase(&base, PASSPHRASE, NEW_PASSPHRASE, PROFILE)
            .unwrap(),
        other => panic!("unknown mode {other}"),
    };
    let next = staged.snapshot;
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = DELETE;
         PRAGMA synchronous = FULL;
         PRAGMA cache_size = 1;
         PRAGMA cache_spill = ON;
         BEGIN IMMEDIATE;",
    )
    .unwrap();
    conn.execute(
        "UPDATE vault_header SET vault_id = ?1, active_generation = ?2, sealed_manifest = ?3 \
         WHERE singleton = 1",
        rusqlite::params![
            next.header.vault_id.as_bytes(),
            &encode_generation(next.header.active_generation),
            &next.header.sealed_manifest
        ],
    )
    .unwrap();
    conn.execute(
        "UPDATE passphrase_slot SET salt = ?1, memory_kib = ?2, passes = ?3, lanes = ?4, \
         wrapped_key = ?5 WHERE singleton = 1",
        rusqlite::params![
            &next.slot.salt,
            next.slot.memory_kib,
            next.slot.passes,
            next.slot.lanes,
            &next.slot.wrapped_key
        ],
    )
    .unwrap();
    for record in &next.records {
        conn.execute(
            "INSERT INTO vault_record (record_id, generation, envelope) VALUES (?1, ?2, ?3) \
             ON CONFLICT (record_id) DO UPDATE SET generation = excluded.generation, \
             envelope = excluded.envelope",
            rusqlite::params![
                record.record_id.as_bytes(),
                &encode_generation(record.generation),
                &record.envelope
            ],
        )
        .unwrap();
    }
    std::process::abort();
}

#[test]
fn interrupted_rotation_and_passphrase_change_keep_the_base() {
    if let Some(value) = env::var_os(LIFECYCLE_CHILD_ENV) {
        let value = value.into_string().unwrap();
        let (mode, path) = value.split_once('|').unwrap();
        interrupted_lifecycle_writer(mode, Path::new(path));
    }

    for mode in ["rotate", "passphrase"] {
        let dir = TestDir::new(&format!("interrupted-{mode}"));
        let path = dir.join("vault.lvault");
        let fixture = fixture();
        drop(VaultStore::create(&path, &fixture.snapshot).unwrap());
        let original = VaultStore::open(&path).unwrap().load().unwrap();

        let status = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                LIFECYCLE_TEST_NAME,
                "--nocapture",
                "--test-threads=1",
            ])
            .env(
                LIFECYCLE_CHILD_ENV,
                format!("{mode}|{}", path.to_str().unwrap()),
            )
            .status()
            .unwrap();
        assert!(
            !status.success(),
            "{mode}: the child must die before committing"
        );
        assert!(
            dir.join("vault.lvault-journal").exists(),
            "{mode}: the interrupted writer leaves a hot journal"
        );

        let store = VaultStore::open(&path).unwrap();
        let recovered = store.load().unwrap();
        assert_eq!(recovered, original, "{mode}: rolled back to the base");
        assert_eq!(
            recovered.header.active_generation,
            original.header.active_generation
        );
        let session = UnlockedVault::unlock(&recovered, PASSPHRASE).unwrap();
        session.verify_all(&recovered).unwrap();
        assert_eq!(
            session
                .read_record(&recovered, &fixture.second)
                .unwrap()
                .expose_secret(),
            contents("beta")
        );
        assert!(UnlockedVault::unlock(&recovered, NEW_PASSPHRASE).is_err());
        drop(store);
        assert_eq!(dir.files(), ["vault.lvault"], "{mode}");
    }
}
