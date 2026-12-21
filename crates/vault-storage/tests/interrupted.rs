//! A writer process that dies before COMMIT leaves the vault at its base.
//! All passphrases and contents are synthetic.

mod common;

use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use common::{MARKER, PASSPHRASE, TestDir, contains, contents, fixture};
use vault_core::UnlockedVault;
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
