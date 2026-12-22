//! Listing and removal of leftover temporary files. Every file is synthetic.

mod common;

use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, SystemTime};

use common::{TestDir, fixture};
use vault_storage::{STALE_TEMPORARY_MIN_AGE, StorageError, VaultStore};

const LEFTOVER: &str = ".vault.lvault.lvault-tmp-4242-0abcdef0-7.tmp";
const LEFTOVER_JOURNAL: &str = ".vault.lvault.lvault-tmp-4242-0abcdef0-7.tmp-journal";
const OTHER_TARGET: &str = ".backup.lvault.lvault-tmp-17-00000001-0.tmp";

/// Write a synthetic file and date its modification two hours back.
fn old_file(path: &Path) {
    fs::write(path, b"synthetic leftover").unwrap();
    age(path);
}

fn age(path: &Path) {
    let then = SystemTime::now() - Duration::from_secs(2 * 60 * 60);
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(then)
        .unwrap();
}

#[test]
fn only_old_regular_files_with_the_exact_pattern_are_listed() {
    let dir = TestDir::new("temporaries-list");
    for name in [LEFTOVER, LEFTOVER_JOURNAL, OTHER_TARGET] {
        old_file(&dir.join(name));
    }
    // Look-alikes that are not this crate's temporary files.
    for name in [
        "vault.lvault",
        ".vault.lvault.4242-0abcdef0-7.tmp",
        ".vault.lvault.lvault-tmp-4242-0abcdef0-7.tmp.bak",
        "notes.tmp",
    ] {
        old_file(&dir.join(name));
    }
    // A recent leftover, and a directory with a matching name.
    fs::write(
        dir.join(".vault.lvault.lvault-tmp-4242-0abcdef0-8.tmp"),
        b"synthetic recent leftover",
    )
    .unwrap();
    fs::create_dir(dir.join(".vault.lvault.lvault-tmp-4242-0abcdef0-9.tmp")).unwrap();

    let all = VaultStore::stale_temporaries(dir.path(), STALE_TEMPORARY_MIN_AGE).unwrap();
    assert_eq!(
        all,
        [
            dir.join(OTHER_TARGET),
            dir.join(LEFTOVER),
            dir.join(LEFTOVER_JOURNAL)
        ]
    );
    // Scoped to one vault path, which no longer needs to exist.
    fs::remove_file(dir.join("vault.lvault")).unwrap();
    assert_eq!(
        VaultStore::stale_temporaries(&dir.join("vault.lvault"), STALE_TEMPORARY_MIN_AGE).unwrap(),
        [dir.join(LEFTOVER), dir.join(LEFTOVER_JOURNAL)]
    );
    assert_eq!(
        VaultStore::stale_temporaries(&dir.join("missing").join("x"), Duration::ZERO).unwrap_err(),
        StorageError::NotFound
    );
}

#[test]
fn removal_repeats_every_check() {
    let dir = TestDir::new("temporaries-remove");
    let unrelated = dir.join("vault.lvault");
    old_file(&unrelated);
    assert_eq!(
        VaultStore::remove_stale_temporary(&unrelated, Duration::ZERO).unwrap_err(),
        StorageError::Io(ErrorKind::InvalidInput)
    );
    assert!(unrelated.exists());

    let matching_dir = dir.join(".vault.lvault.lvault-tmp-1-00000000-0.tmp");
    fs::create_dir(&matching_dir).unwrap();
    assert_eq!(
        VaultStore::remove_stale_temporary(&matching_dir, Duration::ZERO).unwrap_err(),
        StorageError::Io(ErrorKind::InvalidInput)
    );
    assert!(matching_dir.is_dir());

    let leftover = dir.join(LEFTOVER);
    fs::write(&leftover, b"synthetic recent leftover").unwrap();
    assert_eq!(
        VaultStore::remove_stale_temporary(&leftover, STALE_TEMPORARY_MIN_AGE).unwrap_err(),
        StorageError::Busy
    );
    assert!(leftover.exists());
    age(&leftover);
    VaultStore::remove_stale_temporary(&leftover, STALE_TEMPORARY_MIN_AGE).unwrap();
    assert!(!leftover.exists());
    assert_eq!(
        VaultStore::remove_stale_temporary(&leftover, Duration::ZERO).unwrap_err(),
        StorageError::NotFound
    );
}

/// A successful create and backup leave nothing for the cleanup to find, and
/// the cleanup never touches vault or backup files.
#[test]
fn completed_operations_leave_no_temporaries() {
    let dir = TestDir::new("temporaries-clean");
    let path = dir.join("vault.lvault");
    let store = VaultStore::create(&path, &fixture().snapshot).unwrap();
    store.backup_to(&dir.join("backup.lvault")).unwrap();
    assert!(
        VaultStore::stale_temporaries(dir.path(), Duration::ZERO)
            .unwrap()
            .is_empty()
    );
    assert_eq!(dir.files(), ["backup.lvault", "vault.lvault"]);
}

/// On Windows, a leftover that any process holds open is in use.
#[cfg(windows)]
#[test]
fn open_temporaries_are_in_use_on_windows() {
    let dir = TestDir::new("temporaries-open");
    let leftover = dir.join(LEFTOVER);
    old_file(&leftover);
    let held = File::open(&leftover).unwrap();
    assert!(
        VaultStore::stale_temporaries(dir.path(), Duration::ZERO)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        VaultStore::remove_stale_temporary(&leftover, Duration::ZERO).unwrap_err(),
        StorageError::Busy
    );
    drop(held);

    // A SQLite connection, as during a create, holds it open too.
    let conn = rusqlite::Connection::open(&leftover).unwrap();
    assert_eq!(
        VaultStore::remove_stale_temporary(&leftover, Duration::ZERO).unwrap_err(),
        StorageError::Busy
    );
    drop(conn);
    VaultStore::remove_stale_temporary(&leftover, Duration::ZERO).unwrap();
}

/// Links are never listed or followed, even with a matching name.
#[cfg(unix)]
#[test]
fn links_are_never_listed_or_removed() {
    let dir = TestDir::new("temporaries-link");
    let target = dir.join("vault.lvault");
    old_file(&target);
    let link = dir.join(LEFTOVER);
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(
        VaultStore::stale_temporaries(dir.path(), Duration::ZERO)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        VaultStore::remove_stale_temporary(&link, Duration::ZERO).unwrap_err(),
        StorageError::Io(ErrorKind::InvalidInput)
    );
    assert!(target.exists());
    assert!(fs::symlink_metadata(&link).is_ok());
}

/// A vault can never be given a temporary file name, so the cleanup can
/// never match one.
#[test]
fn temporary_names_are_refused_as_destinations() {
    let dir = TestDir::new("temporaries-reserved");
    let fixture = fixture();
    let store = VaultStore::create(&dir.join("vault.lvault"), &fixture.snapshot).unwrap();
    for name in [LEFTOVER, OTHER_TARGET, ".x.lvault-tmp-1-00000000-0.tmp"] {
        let target = dir.join(name);
        assert!(vault_storage::has_reserved_suffix(&target), "{name}");
        assert_eq!(
            VaultStore::create(&target, &fixture.snapshot).unwrap_err(),
            StorageError::ReservedName
        );
        assert_eq!(
            store.backup_to(&target).unwrap_err(),
            StorageError::ReservedName
        );
    }
    drop(store);
    assert_eq!(dir.files(), ["vault.lvault"]);
    // Ordinary names stay allowed.
    assert!(!vault_storage::has_reserved_suffix(&dir.join("vault.tmp")));
    assert!(!vault_storage::has_reserved_suffix(
        &dir.join(".vault.lvault.4242-0abcdef0-7.tmp")
    ));
}
