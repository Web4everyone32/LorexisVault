//! Schema versioning checks and rejection of corrupt or foreign files.
//! All contents are synthetic.

mod common;

use std::fs;
use std::path::Path;

use common::{TestDir, fixture};
use vault_format::FormatError;
use vault_format::v1::VaultSnapshot;
use vault_storage::{StorageError, VaultStore};

const SCHEMA: &str = include_str!("../../vault-format/schema/v1.sql");
const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../vault-format/tests/fixtures/v1-structural.sqlite"
);

/// Build a database from the canonical schema and rows, then apply `change`.
fn build(path: &Path, snapshot: &VaultSnapshot, change: &str) {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(SCHEMA).unwrap();
    conn.execute(
        "INSERT INTO vault_header VALUES (1, ?1, ?2, ?3)",
        rusqlite::params![
            snapshot.header.vault_id.as_bytes(),
            &snapshot.header.active_generation.get().to_be_bytes(),
            &snapshot.header.sealed_manifest
        ],
    )
    .unwrap();
    let slot = &snapshot.slot;
    conn.execute(
        "INSERT INTO passphrase_slot VALUES (1, ?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![
            &slot.salt,
            slot.memory_kib,
            slot.passes,
            slot.lanes,
            &slot.wrapped_key
        ],
    )
    .unwrap();
    for record in &snapshot.records {
        conn.execute(
            "INSERT INTO vault_record VALUES (?1, ?2, ?3)",
            rusqlite::params![
                record.record_id.as_bytes(),
                &record.generation.get().to_be_bytes(),
                &record.envelope
            ],
        )
        .unwrap();
    }
    conn.execute_batch(change).unwrap();
    conn.close().unwrap();
}

#[test]
fn independently_built_canonical_database_is_accepted() {
    let dir = TestDir::new("canonical");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    build(&path, &fixture.snapshot, "");
    let mut expected = fixture.snapshot.clone();
    expected.records.sort_by_key(|row| row.record_id);
    assert_eq!(
        VaultStore::open_untrusted_snapshot(&path)
            .unwrap()
            .load()
            .unwrap(),
        expected
    );
    assert_eq!(VaultStore::open(&path).unwrap().load().unwrap(), expected);
}

#[test]
fn python_generated_fixture_loads_structurally() {
    let dir = TestDir::new("fixture");
    let path = dir.join("v1-structural.sqlite");
    fs::copy(FIXTURE, &path).unwrap();
    let store = VaultStore::open_untrusted_snapshot(&path).unwrap();
    let snapshot = store.load().unwrap();
    snapshot.validate_structure().unwrap();
    drop(store);
    assert_eq!(dir.files(), ["v1-structural.sqlite"]);
}

#[test]
fn schema_deviations_are_rejected() {
    let fixture = fixture();
    let cases: [(&str, &str, StorageError); 9] = [
        (
            "extra-table",
            "CREATE TABLE extra (value BLOB) STRICT;",
            StorageError::InvalidSchema,
        ),
        (
            "trigger",
            "CREATE TRIGGER audit AFTER UPDATE ON vault_header BEGIN SELECT 1; END;",
            StorageError::InvalidSchema,
        ),
        (
            "view",
            "CREATE VIEW records AS SELECT record_id FROM vault_record;",
            StorageError::InvalidSchema,
        ),
        (
            "index",
            "CREATE INDEX by_generation ON vault_record (generation);",
            StorageError::InvalidSchema,
        ),
        (
            "extra-column",
            "ALTER TABLE vault_record ADD COLUMN label TEXT;",
            StorageError::InvalidSchema,
        ),
        (
            "user-version",
            "PRAGMA user_version = 2;",
            StorageError::UnsupportedVersion,
        ),
        (
            "user-version-zero",
            "PRAGMA user_version = 0;",
            StorageError::UnsupportedVersion,
        ),
        (
            "application-id",
            "PRAGMA application_id = 1;",
            StorageError::WrongFormat,
        ),
        (
            "wal",
            "PRAGMA journal_mode = WAL;",
            StorageError::Format(FormatError::InvalidSnapshot),
        ),
    ];
    for (name, change, expected) in cases {
        let dir = TestDir::new(name);
        let path = dir.join("vault.lvault");
        build(&path, &fixture.snapshot, change);
        let before = fs::read(&path).unwrap();
        assert_eq!(
            VaultStore::open(&path).unwrap_err(),
            expected,
            "open {name}"
        );
        assert_eq!(
            VaultStore::open_untrusted_snapshot(&path).unwrap_err(),
            expected,
            "untrusted {name}"
        );
        assert_eq!(fs::read(&path).unwrap(), before, "{name} unchanged");
        assert_eq!(dir.files(), ["vault.lvault"], "{name} sidecars");
    }
}

#[test]
fn row_count_violations_are_rejected_on_load() {
    let fixture = fixture();
    let dir = TestDir::new("rows");
    let path = dir.join("vault.lvault");
    build(&path, &fixture.snapshot, "DELETE FROM passphrase_slot;");
    assert_eq!(
        VaultStore::open(&path).unwrap().load().unwrap_err(),
        StorageError::Format(FormatError::InvalidSnapshot)
    );

    let other = dir.join("generation.lvault");
    build(
        &other,
        &fixture.snapshot,
        "UPDATE vault_record SET generation = x'0000000000000002';",
    );
    assert_eq!(
        VaultStore::open(&other).unwrap().load().unwrap_err(),
        StorageError::Format(FormatError::InvalidSnapshot)
    );
}

#[test]
fn corrupt_files_are_rejected_without_panic() {
    let dir = TestDir::new("corrupt");
    let source = dir.join("source.lvault");
    let fixture = fixture();
    drop(VaultStore::create(&source, &fixture.snapshot).unwrap());
    let bytes = fs::read(&source).unwrap();

    let write = |name: &str, contents: &[u8]| {
        let path = dir.join(name);
        fs::write(&path, contents).unwrap();
        path
    };
    let check = |path: &Path| {
        let error = VaultStore::open(path).unwrap_err();
        assert!(
            !matches!(error, StorageError::InvalidSchema),
            "{error:?} for {path:?}"
        );
        assert!(VaultStore::open_untrusted_snapshot(path).is_err());
        error
    };

    assert_eq!(
        check(&write("empty.lvault", b"")),
        StorageError::Format(FormatError::Truncated)
    );
    assert_eq!(
        check(&write("short.lvault", &bytes[..50])),
        StorageError::Format(FormatError::Truncated)
    );
    assert_eq!(
        check(&write("truncated.lvault", &bytes[..bytes.len() - 4096])),
        StorageError::Format(FormatError::InvalidSnapshot)
    );
    assert_eq!(
        check(&write("partial-page.lvault", &bytes[..bytes.len() - 7])),
        StorageError::Format(FormatError::InvalidSnapshot)
    );
    assert_eq!(
        check(&write("foreign.lvault", &[0x42; 8192])),
        StorageError::WrongFormat
    );

    for (offset, label) in [
        (0, "magic"),
        (16, "page-size"),
        (18, "write-version"),
        (21, "payload-fraction"),
        (28, "page-count"),
        (44, "schema-format"),
        (56, "encoding"),
        (60, "user-version"),
        (68, "application-id"),
        (72, "reserved"),
        (92, "version-valid-for"),
    ] {
        let mut flipped = bytes.clone();
        flipped[offset] ^= 0x01;
        check(&write(&format!("flip-{label}.lvault"), &flipped));
    }

    // Damage in the schema page is caught by SQLite or the schema check.
    let mut damaged = bytes.clone();
    for byte in &mut damaged[100..4096] {
        *byte = 0xff;
    }
    let path = write("damaged-schema.lvault", &damaged);
    assert!(VaultStore::open(&path).is_err());
    assert!(VaultStore::open_untrusted_snapshot(&path).is_err());
}

/// Swapping table root pages keeps the schema text identical but points each
/// table at another table's rows; verification compares root pages too.
#[test]
fn swapped_root_pages_are_rejected() {
    let fixture = fixture();
    let dir = TestDir::new("rootpage");
    let path = dir.join("vault.lvault");
    drop(VaultStore::create(&path, &fixture.snapshot).unwrap());
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, false)
            .unwrap();
        conn.execute_batch(
            "PRAGMA writable_schema = ON;
             UPDATE sqlite_schema SET rootpage = CASE name
                 WHEN 'vault_header' THEN 3 WHEN 'passphrase_slot' THEN 2 END
                 WHERE name IN ('vault_header', 'passphrase_slot');
             PRAGMA writable_schema = OFF;",
        )
        .unwrap();
    }
    assert_eq!(
        VaultStore::open_untrusted_snapshot(&path).unwrap_err(),
        StorageError::InvalidSchema
    );
    assert_eq!(
        VaultStore::open(&path).unwrap_err(),
        StorageError::InvalidSchema
    );
}
