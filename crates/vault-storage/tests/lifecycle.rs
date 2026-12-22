//! Persistent create, reopen, key lifecycle, backup, and plaintext checks.
//! All passphrases and contents are synthetic.

mod common;

use std::fs;
use std::io::Read;

use common::{MARKER, NEW_PASSPHRASE, PASSPHRASE, PROFILE, TestDir, contains, contents, fixture};
use vault_core::{UnlockedVault, VaultError};
use vault_format::FormatError;
use vault_storage::{StorageError, VaultStore};

#[test]
fn create_reopen_load_and_unlock() {
    let dir = TestDir::new("create");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    let created = VaultStore::create(&path, &fixture.snapshot).unwrap();
    assert_eq!(created.path(), path);
    drop(created);
    assert_eq!(dir.files(), ["vault.lvault"]);

    let store = VaultStore::open(&path).unwrap();
    let loaded = store.load().unwrap();
    let mut expected = fixture.snapshot.records.clone();
    expected.sort_by_key(|row| row.record_id);
    assert_eq!(loaded.header, fixture.snapshot.header);
    assert_eq!(loaded.slot, fixture.snapshot.slot);
    assert_eq!(loaded.records, expected);

    let session = UnlockedVault::unlock(&loaded, PASSPHRASE).unwrap();
    assert_eq!(
        session
            .read_record(&loaded, &fixture.first)
            .unwrap()
            .expose_secret(),
        contents("alpha")
    );
    assert_eq!(
        session
            .read_record(&loaded, &fixture.second)
            .unwrap()
            .expose_secret(),
        contents("beta")
    );
    session.verify_all(&loaded).unwrap();
    assert!(!format!("{store:?}").contains("records"));
}

#[test]
fn create_and_backup_refuse_existing_paths() {
    let dir = TestDir::new("exists");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    let store = VaultStore::create(&path, &fixture.snapshot).unwrap();
    let original = fs::read(&path).unwrap();

    assert_eq!(
        VaultStore::create(&path, &fixture.snapshot).unwrap_err(),
        StorageError::AlreadyExists
    );
    assert_eq!(fs::read(&path).unwrap(), original);

    let occupied = dir.join("occupied.lvault");
    fs::write(&occupied, b"synthetic unrelated file").unwrap();
    assert_eq!(
        VaultStore::create(&occupied, &fixture.snapshot).unwrap_err(),
        StorageError::AlreadyExists
    );
    assert_eq!(
        store.backup_to(&occupied).unwrap_err(),
        StorageError::AlreadyExists
    );
    assert_eq!(fs::read(&occupied).unwrap(), b"synthetic unrelated file");

    // A stray journal next to a new path could be applied to the new file.
    let stray = dir.join("stray.lvault");
    fs::write(dir.join("stray.lvault-journal"), b"synthetic journal").unwrap();
    assert_eq!(
        VaultStore::create(&stray, &fixture.snapshot).unwrap_err(),
        StorageError::AlreadyExists
    );
    assert_eq!(
        store.backup_to(&stray).unwrap_err(),
        StorageError::AlreadyExists
    );
    assert!(!stray.exists());

    let mut invalid = fixture.snapshot.clone();
    invalid.header.sealed_manifest.clear();
    assert_eq!(
        VaultStore::create(&dir.join("invalid.lvault"), &invalid).unwrap_err(),
        StorageError::Format(FormatError::Truncated)
    );
    drop(store);
    assert_eq!(
        dir.files(),
        ["occupied.lvault", "stray.lvault-journal", "vault.lvault"]
    );
}

#[test]
fn open_reports_missing_files() {
    let dir = TestDir::new("missing");
    assert_eq!(
        VaultStore::open(&dir.join("absent.lvault")).unwrap_err(),
        StorageError::NotFound
    );
    assert_eq!(
        VaultStore::open_untrusted_snapshot(&dir.join("absent.lvault")).unwrap_err(),
        StorageError::NotFound
    );
    assert!(dir.files().is_empty());
}

#[test]
fn passphrase_change_persists() {
    let dir = TestDir::new("passphrase");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    let mut store = VaultStore::create(&path, &fixture.snapshot).unwrap();
    let base = store.load().unwrap();
    let staged = fixture
        .session
        .change_passphrase(&base, PASSPHRASE, NEW_PASSPHRASE, PROFILE)
        .unwrap();
    store.commit(&base, &staged.snapshot).unwrap();
    drop(store);

    let reopened = VaultStore::open(&path).unwrap().load().unwrap();
    assert_ne!(reopened.slot, base.slot);
    assert_eq!(
        UnlockedVault::unlock(&reopened, PASSPHRASE).unwrap_err(),
        VaultError::UnlockFailed
    );
    let session = UnlockedVault::unlock(&reopened, NEW_PASSPHRASE).unwrap();
    assert_eq!(session.generation().get(), 1);
    assert_eq!(
        session
            .read_record(&reopened, &fixture.first)
            .unwrap()
            .expose_secret(),
        contents("alpha")
    );
}

#[test]
fn rotation_persists() {
    let dir = TestDir::new("rotate");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    let mut store = VaultStore::create(&path, &fixture.snapshot).unwrap();
    let base = store.load().unwrap();
    let staged = fixture.session.rotate(&base, PASSPHRASE).unwrap();
    store.commit(&base, &staged.snapshot).unwrap();

    // The superseded snapshot is no longer a valid base.
    assert_eq!(
        store.commit(&base, &staged.snapshot).unwrap_err(),
        StorageError::Conflict
    );
    drop(store);

    let reopened = VaultStore::open(&path).unwrap().load().unwrap();
    assert_eq!(reopened.header.active_generation.get(), 2);
    assert!(reopened.records.iter().all(|row| row.generation.get() == 2));
    let session = UnlockedVault::unlock(&reopened, PASSPHRASE).unwrap();
    assert_eq!(session.generation().get(), 2);
    assert_eq!(
        session
            .read_record(&reopened, &fixture.second)
            .unwrap()
            .expose_secret(),
        contents("beta")
    );
    session.verify_all(&reopened).unwrap();
}

#[test]
fn record_insert_update_and_removal_persist() {
    let dir = TestDir::new("records");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    let mut store = VaultStore::create(&path, &fixture.snapshot).unwrap();
    let base = store.load().unwrap();
    let session = UnlockedVault::unlock(&base, PASSPHRASE).unwrap();

    let updated = session
        .put_record(&base, &fixture.first, &contents("alpha revised"))
        .unwrap();
    store.commit(&base, &updated.snapshot).unwrap();
    let base = store.load().unwrap();
    let removed = updated
        .session
        .remove_record(&base, &fixture.second)
        .unwrap();
    store.commit(&base, &removed.snapshot).unwrap();
    let base = store.load().unwrap();
    let (third, inserted) = removed
        .session
        .insert_record(&base, &contents("gamma"))
        .unwrap();
    store.commit(&base, &inserted.snapshot).unwrap();
    drop(store);

    let reopened = VaultStore::open(&path).unwrap().load().unwrap();
    let session = UnlockedVault::unlock(&reopened, PASSPHRASE).unwrap();
    assert_eq!(reopened.records.len(), 2);
    assert_eq!(
        session
            .read_record(&reopened, &fixture.first)
            .unwrap()
            .expose_secret(),
        contents("alpha revised")
    );
    assert_eq!(
        session
            .read_record(&reopened, &third)
            .unwrap()
            .expose_secret(),
        contents("gamma")
    );
    assert_eq!(
        session.read_record(&reopened, &fixture.second).unwrap_err(),
        VaultError::RecordNotFound
    );
}

#[test]
fn commit_rejects_invalid_or_foreign_next_and_keeps_base() {
    let dir = TestDir::new("invalid-next");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    let mut store = VaultStore::create(&path, &fixture.snapshot).unwrap();
    let base = store.load().unwrap();

    let mut invalid = base.clone();
    invalid.slot.passes = 0;
    assert_eq!(
        store.commit(&base, &invalid).unwrap_err(),
        StorageError::Format(FormatError::InvalidParameters)
    );
    let mut duplicate = base.clone();
    duplicate.records.push(duplicate.records[0].clone());
    assert_eq!(
        store.commit(&base, &duplicate).unwrap_err(),
        StorageError::Format(FormatError::InvalidSnapshot)
    );
    let mut foreign = base.clone();
    foreign.header.vault_id = vault_format::v1::VaultId::new([0x5a; 16]).unwrap();
    assert_eq!(
        store.commit(&base, &foreign).unwrap_err(),
        StorageError::Conflict
    );
    let mut stale = base.clone();
    stale.records.pop();
    assert_eq!(
        store.commit(&stale, &base).unwrap_err(),
        StorageError::Conflict
    );
    // Record order in the base does not matter.
    let mut reordered = base.clone();
    reordered.records.reverse();
    store.commit(&reordered, &base).unwrap();
    assert_eq!(store.load().unwrap(), base);
    drop(store);
    assert_eq!(dir.files(), ["vault.lvault"]);
}

#[test]
fn files_never_contain_plaintext_or_passphrases() {
    let dir = TestDir::new("plaintext");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    let mut store = VaultStore::create(&path, &fixture.snapshot).unwrap();
    let base = store.load().unwrap();
    let updated = fixture
        .session
        .put_record(&base, &fixture.first, &contents("alpha updated"))
        .unwrap();
    store.commit(&base, &updated.snapshot).unwrap();
    let base = store.load().unwrap();
    let changed = updated
        .session
        .change_passphrase(&base, PASSPHRASE, NEW_PASSPHRASE, PROFILE)
        .unwrap();
    store.commit(&base, &changed.snapshot).unwrap();
    store.backup_to(&dir.join("backup.lvault")).unwrap();
    drop(store);

    assert_eq!(dir.files(), ["backup.lvault", "vault.lvault"]);
    for name in dir.files() {
        let mut bytes = Vec::new();
        fs::File::open(dir.join(&name))
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(!bytes.is_empty(), "{name}");
        for secret in [MARKER, PASSPHRASE, NEW_PASSPHRASE, b"alpha updated"] {
            assert!(!contains(&bytes, secret), "{name}");
        }
    }
}

#[test]
fn backup_is_a_standalone_snapshot() {
    let dir = TestDir::new("backup");
    let path = dir.join("vault.lvault");
    let backup = dir.join("backup.lvault");
    let fixture = fixture();
    let store = VaultStore::create(&path, &fixture.snapshot).unwrap();
    store.backup_to(&backup).unwrap();
    assert_eq!(dir.files(), ["backup.lvault", "vault.lvault"]);

    let bytes = fs::read(&backup).unwrap();
    vault_format::preflight_snapshot(&bytes, bytes.len() as u64).unwrap();
    let copy = VaultStore::open_untrusted_snapshot(&backup).unwrap();
    let loaded = copy.load().unwrap();
    assert_eq!(loaded, store.load().unwrap());
    UnlockedVault::unlock(&loaded, PASSPHRASE)
        .unwrap()
        .verify_all(&loaded)
        .unwrap();
    drop(copy);
    drop(store);

    // A journal next to a staged snapshot means it is not standalone.
    fs::write(dir.join("backup.lvault-journal"), b"").unwrap();
    assert_eq!(
        VaultStore::open_untrusted_snapshot(&backup).unwrap_err(),
        StorageError::Format(FormatError::InvalidSnapshot)
    );
    fs::remove_file(dir.join("backup.lvault-journal")).unwrap();
    fs::write(dir.join("backup.lvault-wal"), b"").unwrap();
    assert_eq!(
        VaultStore::open_untrusted_snapshot(&backup).unwrap_err(),
        StorageError::UnexpectedSidecar
    );
    assert_eq!(
        VaultStore::open(&backup).unwrap_err(),
        StorageError::UnexpectedSidecar
    );
}

/// A destination named like a sidecar of an existing vault would be deleted
/// or would block the vault the next time SQLite opens it, so it is refused.
#[test]
fn sidecar_named_destinations_are_refused() {
    let fixture = fixture();
    let dir = TestDir::new("reserved-names");
    let path = dir.join("v.lvault");
    let store = VaultStore::create(&path, &fixture.snapshot).unwrap();
    let stored = store.load().unwrap();
    for name in [
        "v.lvault-journal",
        "v.lvault-wal",
        "v.lvault-shm",
        "copy-JOURNAL",
        "v.lvault-journal.",
        "v.lvault-journal ",
        "v.lvault-journal. .",
        "v.lvault-wal.",
        "stream:name",
    ] {
        let target = dir.join(name);
        assert_eq!(
            store.backup_to(&target).unwrap_err(),
            StorageError::ReservedName
        );
        assert_eq!(
            VaultStore::create(&target, &fixture.snapshot).unwrap_err(),
            StorageError::ReservedName
        );
        assert!(!target.exists(), "{name}");
    }
    drop(store);
    assert_eq!(dir.files(), ["v.lvault"]);
    assert_eq!(VaultStore::open(&path).unwrap().load().unwrap(), stored);
}

/// A commit that would grow the vault past the 1 GiB v1 file limit fails
/// with `TooLarge` and leaves the stored vault unchanged. It writes about
/// 1 GiB, so it runs in release builds with `--ignored`.
#[test]
#[ignore = "writes about 1 GiB; run with --release -- --ignored"]
fn commits_past_the_file_limit_are_refused() {
    use vault_format::v1::{RecordId, RecordRow};

    let fixture = fixture();
    let dir = TestDir::new("too-large");
    let path = dir.join("vault.lvault");
    let mut store = VaultStore::create(&path, &fixture.snapshot).unwrap();
    let base = store.load().unwrap();
    let mut next = base.clone();
    for index in 1..=70_u32 {
        let mut id = [0x51_u8; 16];
        id[12..].copy_from_slice(&index.to_be_bytes());
        next.records.push(RecordRow {
            record_id: RecordId::new(id).unwrap(),
            generation: base.header.active_generation,
            envelope: vec![0xa5; 16 * 1024 * 1024],
        });
    }
    assert_eq!(
        store.commit(&base, &next).unwrap_err(),
        StorageError::TooLarge
    );
    assert_eq!(store.load().unwrap(), base);
    drop(store);
    assert!(fs::metadata(&path).unwrap().len() < 1024 * 1024 * 1024);
    assert_eq!(VaultStore::open(&path).unwrap().load().unwrap(), base);
}

#[test]
fn untrusted_snapshot_is_read_only() {
    let dir = TestDir::new("read-only");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    drop(VaultStore::create(&path, &fixture.snapshot).unwrap());
    let before = fs::read(&path).unwrap();
    let mut copy = VaultStore::open_untrusted_snapshot(&path).unwrap();
    let base = copy.load().unwrap();
    let mut next = base.clone();
    next.records.pop();
    assert!(matches!(
        copy.commit(&base, &next).unwrap_err(),
        StorageError::Sqlite(_) | StorageError::Busy
    ));
    drop(copy);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(dir.files(), ["vault.lvault"]);
}
