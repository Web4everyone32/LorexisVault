//! Publishing without hard links, as on FAT32, exFAT, and some network
//! shares. The copy fallback is forced through the per-thread test seam, so
//! these tests run on any volume. All passphrases and contents are synthetic.

mod common;

use std::fs;

use common::{PASSPHRASE, TestDir, fixture};
use vault_core::UnlockedVault;
use vault_storage::{StorageError, VaultStore, set_hard_links_disabled_for_tests};

/// Disables hard links on this thread until dropped.
struct NoHardLinks;

impl NoHardLinks {
    fn new() -> Self {
        set_hard_links_disabled_for_tests(true);
        Self
    }
}

impl Drop for NoHardLinks {
    fn drop(&mut self) {
        set_hard_links_disabled_for_tests(false);
    }
}

#[test]
fn create_without_hard_links_publishes_a_loadable_copy() {
    let _guard = NoHardLinks::new();
    let dir = TestDir::new("publish-create");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    let created = VaultStore::create(&path, &fixture.snapshot).unwrap();
    let created_rows = created.load().unwrap();
    drop(created);
    assert_eq!(dir.files(), ["vault.lvault"]);

    let reopened = VaultStore::open(&path).unwrap().load().unwrap();
    assert_eq!(reopened, created_rows);
    assert_eq!(reopened.header, fixture.snapshot.header);
    assert_eq!(reopened.slot, fixture.snapshot.slot);
    let mut expected = fixture.snapshot.records.clone();
    expected.sort_by_key(|row| row.record_id);
    assert_eq!(reopened.records, expected);
    UnlockedVault::unlock(&reopened, PASSPHRASE)
        .unwrap()
        .verify_all(&reopened)
        .unwrap();
}

#[test]
fn backup_without_hard_links_publishes_an_identical_snapshot() {
    let dir = TestDir::new("publish-backup");
    let path = dir.join("vault.lvault");
    let backup = dir.join("backup.lvault");
    let fixture = fixture();
    // The source is created with links available, so only the backup uses
    // the fallback.
    let store = VaultStore::create(&path, &fixture.snapshot).unwrap();
    let _guard = NoHardLinks::new();
    store.backup_to(&backup).unwrap();
    assert_eq!(dir.files(), ["backup.lvault", "vault.lvault"]);

    let copy = VaultStore::open_untrusted_snapshot(&backup).unwrap();
    let loaded = copy.load().unwrap();
    assert_eq!(loaded, store.load().unwrap());
    UnlockedVault::unlock(&loaded, PASSPHRASE)
        .unwrap()
        .verify_all(&loaded)
        .unwrap();
}

#[test]
fn without_hard_links_existing_destinations_are_refused_unchanged() {
    let _guard = NoHardLinks::new();
    let dir = TestDir::new("publish-exists");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    let store = VaultStore::create(&path, &fixture.snapshot).unwrap();
    let original = fs::read(&path).unwrap();

    assert_eq!(
        VaultStore::create(&path, &fixture.snapshot).unwrap_err(),
        StorageError::AlreadyExists
    );
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(
        store.backup_to(&path).unwrap_err(),
        StorageError::AlreadyExists
    );
    assert_eq!(fs::read(&path).unwrap(), original);

    let occupied = dir.join("occupied.lvault");
    let unrelated = b"synthetic unrelated file".to_vec();
    fs::write(&occupied, &unrelated).unwrap();
    assert_eq!(
        VaultStore::create(&occupied, &fixture.snapshot).unwrap_err(),
        StorageError::AlreadyExists
    );
    assert_eq!(
        store.backup_to(&occupied).unwrap_err(),
        StorageError::AlreadyExists
    );
    assert_eq!(fs::read(&occupied).unwrap(), unrelated);

    drop(store);
    // No temporary file or journal remains after the refused publishes.
    assert_eq!(dir.files(), ["occupied.lvault", "vault.lvault"]);
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn no_temporary_files_remain_after_fallback_publishing() {
    let _guard = NoHardLinks::new();
    let dir = TestDir::new("publish-clean");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    let store = VaultStore::create(&path, &fixture.snapshot).unwrap();
    assert_eq!(dir.files(), ["vault.lvault"]);
    store.backup_to(&dir.join("first.lvault")).unwrap();
    store.backup_to(&dir.join("second.lvault")).unwrap();
    drop(store);
    assert_eq!(
        dir.files(),
        ["first.lvault", "second.lvault", "vault.lvault"]
    );
    assert_eq!(
        fs::read(dir.join("first.lvault")).unwrap(),
        fs::read(dir.join("second.lvault")).unwrap()
    );
}

/// New vaults and backups are owner-only on Unix, whichever way they are
/// published.
#[cfg(unix)]
#[test]
fn published_files_are_owner_only_on_unix() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = common::fixture();
    for links_disabled in [false, true] {
        vault_storage::set_hard_links_disabled_for_tests(links_disabled);
        let dir = common::TestDir::new(&format!("owner-only-{links_disabled}"));
        let path = dir.join("vault.lvault");
        let store = vault_storage::VaultStore::create(&path, &fixture.snapshot).unwrap();
        let backup = dir.join("backup.lvault");
        store.backup_to(&backup).unwrap();
        for file in [&path, &backup] {
            let mode = std::fs::metadata(file).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "{file:?} with hard links disabled: {links_disabled}"
            );
        }
    }
    vault_storage::set_hard_links_disabled_for_tests(false);
}

/// Fails the parent-directory flush after publishing, on this thread, until
/// dropped.
struct FailingParentSync;

impl FailingParentSync {
    fn new() -> Self {
        vault_storage::set_parent_sync_failure_for_tests(true);
        Self
    }
}

impl Drop for FailingParentSync {
    fn drop(&mut self) {
        vault_storage::set_parent_sync_failure_for_tests(false);
    }
}

/// An error after the file was published leaves nothing new at the
/// destination, whether it was linked or copied, and the path stays usable.
#[test]
fn failed_parent_flush_removes_the_published_file() {
    let fixture = fixture();
    for links_disabled in [false, true] {
        set_hard_links_disabled_for_tests(links_disabled);
        let dir = TestDir::new(&format!("publish-sync-{links_disabled}"));
        let path = dir.join("vault.lvault");
        let backup = dir.join("backup.lvault");
        {
            let _failing = FailingParentSync::new();
            assert_eq!(
                VaultStore::create(&path, &fixture.snapshot).unwrap_err(),
                StorageError::Io(std::io::ErrorKind::Other)
            );
        }
        assert!(dir.files().is_empty(), "{:?}", dir.files());

        let store = VaultStore::create(&path, &fixture.snapshot).unwrap();
        {
            let _failing = FailingParentSync::new();
            assert_eq!(
                store.backup_to(&backup).unwrap_err(),
                StorageError::Io(std::io::ErrorKind::Other)
            );
        }
        assert_eq!(dir.files(), ["vault.lvault"]);

        store.backup_to(&backup).unwrap();
        assert_eq!(dir.files(), ["backup.lvault", "vault.lvault"]);
        let loaded = VaultStore::open_untrusted_snapshot(&backup)
            .unwrap()
            .load()
            .unwrap();
        assert_eq!(loaded, store.load().unwrap());
    }
    set_hard_links_disabled_for_tests(false);
}
