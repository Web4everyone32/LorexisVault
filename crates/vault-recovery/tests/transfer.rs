//! Export, verification, and restore tests with synthetic data only.
//!
//! Each scrypt derivation at work factor 18 allocates 256 MiB and each
//! Argon2id derivation 64 MiB, so tests that derive keys hold one lock and
//! run one at a time.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use vault_core::{KdfProfile, UnlockedVault, VaultError};
use vault_format::FormatError;
use vault_format::v1::RecordId;
use vault_recovery::{RecoveryError, TransferError, export_vault, restore_vault, verify_package};
use vault_storage::{StorageError, VaultStore};

const VAULT_PASSPHRASE: &[u8] = b"synthetic transfer vault passphrase";
const RECOVERY_PASSPHRASE: &[u8] = b"synthetic transfer recovery passphrase";
const WRONG_PASSPHRASE: &[u8] = b"synthetic wrong transfer passphrase";
const NEW_VAULT_PASSPHRASE: &[u8] = b"synthetic changed transfer vault passphrase";
const MARKER: &[u8] = b"SYNTHETIC-PLAINTEXT-MARKER-7f3a";
const PROFILE: KdfProfile = KdfProfile::V1_MINIMUM;

/// Written from the age specification by `age_fixture.py`.
const FIXTURE: &[u8] =
    include_bytes!("../../vault-format/tests/fixtures/v1-recovery-synthetic.age");
const FIXTURE_PASSPHRASE: &[u8] = b"public synthetic recovery passphrase";

static SERIAL: Mutex<()> = Mutex::new(());
static DIRS: AtomicU64 = AtomicU64::new(0);

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A fresh, empty directory for one test.
fn test_dir(name: &str) -> PathBuf {
    let count = DIRS.fetch_add(1, Ordering::Relaxed);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("transfer-{name}-{}-{count}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Sorted entry names in `dir`, hidden working files included.
fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn names(list: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = list.iter().map(|name| (*name).to_owned()).collect();
    names.sort();
    names
}

/// A synthetic source vault with three records. Returns the record
/// identifiers and contents in insertion order.
fn source_vault(path: &Path) -> Vec<(RecordId, Vec<u8>)> {
    let staged = UnlockedVault::create(VAULT_PASSPHRASE, PROFILE).unwrap();
    let mut snapshot = staged.snapshot;
    let mut session = staged.session;
    let mut records = Vec::new();
    for label in ["alpha", "beta", "gamma"] {
        let contents = [MARKER, b" ", label.as_bytes()].concat();
        let (id, next) = session.insert_record(&snapshot, &contents).unwrap();
        snapshot = next.snapshot;
        session = next.session;
        records.push((id, contents));
    }
    VaultStore::create(path, &snapshot).unwrap();
    records
}

/// Unlock the vault at `path` and return every record's contents.
fn read_all(path: &Path, passphrase: &[u8], ids: &[RecordId]) -> Vec<Vec<u8>> {
    let snapshot = VaultStore::open(path).unwrap().load().unwrap();
    let session = UnlockedVault::unlock(&snapshot, passphrase).unwrap();
    session.verify_all(&snapshot).unwrap();
    ids.iter()
        .map(|id| {
            session
                .read_record(&snapshot, id)
                .unwrap()
                .expose_secret()
                .to_vec()
        })
        .collect()
}

/// Unlock the vault at `path` and return every record's contents, sorted,
/// with the sorted record identifiers.
fn read_every(path: &Path, passphrase: &[u8]) -> (Vec<Vec<u8>>, Vec<RecordId>) {
    let snapshot = VaultStore::open(path).unwrap().load().unwrap();
    let session = UnlockedVault::unlock(&snapshot, passphrase).unwrap();
    session.verify_all(&snapshot).unwrap();
    let mut ids: Vec<RecordId> = snapshot.records.iter().map(|row| row.record_id).collect();
    ids.sort();
    let mut contents: Vec<Vec<u8>> = ids
        .iter()
        .map(|id| {
            session
                .read_record(&snapshot, id)
                .unwrap()
                .expose_secret()
                .to_vec()
        })
        .collect();
    contents.sort();
    (contents, ids)
}

/// The sorted contents of the synthetic records.
fn sorted_contents(records: &[(RecordId, Vec<u8>)]) -> Vec<Vec<u8>> {
    let mut contents: Vec<Vec<u8>> = records
        .iter()
        .map(|(_, contents)| contents.clone())
        .collect();
    contents.sort();
    contents
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Export the synthetic vault into a new directory.
fn exported(name: &str) -> (PathBuf, PathBuf, PathBuf, Vec<(RecordId, Vec<u8>)>) {
    let dir = test_dir(name);
    let vault = dir.join("source.lvault");
    let package = dir.join("backup.age");
    let records = source_vault(&vault);
    export_vault(&vault, VAULT_PASSPHRASE, RECOVERY_PASSPHRASE, &package).unwrap();
    (dir, vault, package, records)
}

#[test]
fn export_verify_and_restore_round_trip() {
    let _guard = serial();
    let dir = test_dir("round-trip");
    let vault = dir.join("source.lvault");
    let package = dir.join("backup.age");
    let restored = dir.join("restored.lvault");
    let records = source_vault(&vault);
    let source = VaultStore::open(&vault).unwrap().load().unwrap();

    let start = Instant::now();
    let exported = export_vault(&vault, VAULT_PASSPHRASE, RECOVERY_PASSPHRASE, &package).unwrap();
    eprintln!("export: {:?}", start.elapsed());
    assert_eq!(exported.vault_id, source.header.vault_id);
    assert_eq!(exported.generation, source.header.active_generation);
    assert_eq!(exported.records, 3);
    assert_eq!(exported.package_len, fs::metadata(&package).unwrap().len());
    assert_eq!(listing(&dir), names(&["source.lvault", "backup.age"]));

    let start = Instant::now();
    let verified = verify_package(&package, RECOVERY_PASSPHRASE, VAULT_PASSPHRASE).unwrap();
    eprintln!("verify: {:?}", start.elapsed());
    assert_eq!(verified, exported);

    let start = Instant::now();
    let summary = restore_vault(
        &package,
        RECOVERY_PASSPHRASE,
        VAULT_PASSPHRASE,
        &restored,
        PROFILE,
    )
    .unwrap();
    eprintln!("restore: {:?}", start.elapsed());
    assert_ne!(summary.vault_id, exported.vault_id);
    assert_eq!(summary.generation.get(), 1);
    assert_eq!(summary.records, 3);
    assert_eq!(summary.package_len, exported.package_len);
    assert_eq!(
        listing(&dir),
        names(&["source.lvault", "backup.age", "restored.lvault"])
    );

    let ids: Vec<RecordId> = records.iter().map(|(id, _)| *id).collect();
    let expected: Vec<Vec<u8>> = records
        .iter()
        .map(|(_, contents)| contents.clone())
        .collect();
    assert_eq!(read_all(&vault, VAULT_PASSPHRASE, &ids), expected);
    // The restored vault holds the same contents under fresh record
    // identifiers, none shared with the source.
    let (contents, new_ids) = read_every(&restored, VAULT_PASSPHRASE);
    assert_eq!(contents, sorted_contents(&records));
    assert_eq!(new_ids.len(), 3);
    for id in &new_ids {
        assert!(!ids.contains(id), "a source record identifier was reused");
    }
    let new = VaultStore::open(&restored).unwrap().load().unwrap();
    assert_eq!(new.header.vault_id, summary.vault_id);
    assert_ne!(new.slot, source.slot);
    // The source vault is unchanged.
    assert_eq!(VaultStore::open(&vault).unwrap().load().unwrap(), source);
}

#[test]
fn package_contains_no_plaintext_marker() {
    let _guard = serial();
    let (dir, vault, package, _) = exported("no-plaintext");
    let bytes = fs::read(&package).unwrap();
    assert!(bytes.starts_with(b"age-encryption.org/v1\n"));
    assert!(!contains(&bytes, MARKER));
    assert!(!contains(&bytes, b"SQLite format 3"));
    assert!(!contains(&bytes, VAULT_PASSPHRASE));
    assert!(!contains(&bytes, RECOVERY_PASSPHRASE));
    // The vault file itself holds records only in encrypted form.
    assert!(!contains(&fs::read(&vault).unwrap(), MARKER));
    assert_eq!(listing(&dir), names(&["source.lvault", "backup.age"]));
}

#[test]
fn export_refuses_an_existing_package() {
    let _guard = serial();
    let dir = test_dir("export-existing");
    let vault = dir.join("source.lvault");
    let package = dir.join("backup.age");
    source_vault(&vault);
    fs::write(&package, b"existing synthetic file").unwrap();
    assert_eq!(
        export_vault(&vault, VAULT_PASSPHRASE, RECOVERY_PASSPHRASE, &package),
        Err(TransferError::AlreadyExists)
    );
    // With no vault at all the result is still AlreadyExists, so the refusal
    // comes before the vault is opened or any key is derived.
    assert_eq!(
        export_vault(
            &dir.join("missing.lvault"),
            VAULT_PASSPHRASE,
            RECOVERY_PASSPHRASE,
            &package
        ),
        Err(TransferError::AlreadyExists)
    );
    assert_eq!(fs::read(&package).unwrap(), b"existing synthetic file");

    let journal_target = dir.join("other.age");
    fs::write(dir.join("other.age-journal"), b"synthetic sidecar").unwrap();
    assert_eq!(
        export_vault(
            &vault,
            VAULT_PASSPHRASE,
            RECOVERY_PASSPHRASE,
            &journal_target
        ),
        Err(TransferError::AlreadyExists)
    );
    assert_eq!(
        listing(&dir),
        names(&["source.lvault", "backup.age", "other.age-journal"])
    );
}

#[test]
fn export_with_a_wrong_vault_passphrase_writes_nothing() {
    let _guard = serial();
    let dir = test_dir("export-wrong-vault");
    let vault = dir.join("source.lvault");
    let package = dir.join("backup.age");
    source_vault(&vault);
    assert_eq!(
        export_vault(&vault, WRONG_PASSPHRASE, RECOVERY_PASSPHRASE, &package),
        Err(TransferError::Vault(VaultError::UnlockFailed))
    );
    assert_eq!(
        export_vault(&vault, VAULT_PASSPHRASE, b"", &package),
        Err(TransferError::Recovery(RecoveryError::InvalidPassphrase))
    );
    assert_eq!(
        export_vault(
            &dir.join("missing.lvault"),
            VAULT_PASSPHRASE,
            RECOVERY_PASSPHRASE,
            &package
        ),
        Err(TransferError::Storage(StorageError::NotFound))
    );
    assert_eq!(listing(&dir), names(&["source.lvault"]));
}

#[test]
fn restore_refuses_an_existing_destination_before_derivation() {
    let _guard = serial();
    let dir = test_dir("restore-existing");
    let package = dir.join("fixture.age");
    fs::write(&package, FIXTURE).unwrap();
    let destination = dir.join("restored.lvault");
    fs::write(&destination, b"existing synthetic file").unwrap();
    let result = restore_vault(
        &package,
        FIXTURE_PASSPHRASE,
        VAULT_PASSPHRASE,
        &destination,
        PROFILE,
    );
    assert_eq!(result, Err(TransferError::AlreadyExists));
    // A missing package still yields AlreadyExists: the destination is
    // refused before the package is read or any key is derived.
    assert_eq!(
        restore_vault(
            &dir.join("missing.age"),
            FIXTURE_PASSPHRASE,
            VAULT_PASSPHRASE,
            &destination,
            PROFILE,
        ),
        Err(TransferError::AlreadyExists)
    );
    assert_eq!(fs::read(&destination).unwrap(), b"existing synthetic file");

    let sidecar_only = dir.join("other.lvault");
    fs::write(dir.join("other.lvault-wal"), b"synthetic sidecar").unwrap();
    assert_eq!(
        restore_vault(
            &dir.join("missing.age"),
            FIXTURE_PASSPHRASE,
            VAULT_PASSPHRASE,
            &sidecar_only,
            PROFILE,
        ),
        Err(TransferError::AlreadyExists)
    );
    assert_eq!(
        listing(&dir),
        names(&["fixture.age", "restored.lvault", "other.lvault-wal"])
    );
}

#[test]
fn wrong_recovery_passphrase_fails_and_leaves_no_files() {
    let _guard = serial();
    let (dir, _, package, _) = exported("wrong-recovery");
    let before = fs::read(&package).unwrap();
    assert_eq!(
        verify_package(&package, WRONG_PASSPHRASE, VAULT_PASSPHRASE),
        Err(TransferError::Recovery(RecoveryError::DecryptionFailed))
    );
    assert_eq!(
        restore_vault(
            &package,
            WRONG_PASSPHRASE,
            VAULT_PASSPHRASE,
            &dir.join("restored.lvault"),
            PROFILE,
        ),
        Err(TransferError::Recovery(RecoveryError::DecryptionFailed))
    );
    assert_eq!(listing(&dir), names(&["source.lvault", "backup.age"]));
    assert_eq!(fs::read(&package).unwrap(), before);
}

#[test]
fn wrong_vault_passphrase_fails_and_leaves_no_files() {
    let _guard = serial();
    let (dir, _, package, _) = exported("wrong-vault");
    assert_eq!(
        verify_package(&package, RECOVERY_PASSPHRASE, WRONG_PASSPHRASE),
        Err(TransferError::Vault(VaultError::UnlockFailed))
    );
    assert_eq!(
        restore_vault(
            &package,
            RECOVERY_PASSPHRASE,
            WRONG_PASSPHRASE,
            &dir.join("restored.lvault"),
            PROFILE,
        ),
        Err(TransferError::Vault(VaultError::UnlockFailed))
    );
    assert_eq!(
        verify_package(&package, RECOVERY_PASSPHRASE, &[0xff]),
        Err(TransferError::Vault(VaultError::InvalidPassphrase))
    );
    assert_eq!(listing(&dir), names(&["source.lvault", "backup.age"]));
}

#[test]
fn tampered_package_fails() {
    let _guard = serial();
    let (dir, _, package, _) = exported("tampered");
    let mut bytes = fs::read(&package).unwrap();
    // Inside the final STREAM chunk, after the header.
    let at = bytes.len() - 40;
    bytes[at] ^= 0x01;
    let tampered = dir.join("tampered.age");
    fs::write(&tampered, &bytes).unwrap();
    assert_eq!(
        verify_package(&tampered, RECOVERY_PASSPHRASE, VAULT_PASSPHRASE),
        Err(TransferError::Recovery(RecoveryError::DecryptionFailed))
    );
    assert_eq!(
        restore_vault(
            &tampered,
            RECOVERY_PASSPHRASE,
            VAULT_PASSPHRASE,
            &dir.join("restored.lvault"),
            PROFILE,
        ),
        Err(TransferError::Recovery(RecoveryError::DecryptionFailed))
    );
    let truncated = dir.join("truncated.age");
    fs::write(&truncated, &bytes[..bytes.len() - 1]).unwrap();
    assert!(matches!(
        verify_package(&truncated, RECOVERY_PASSPHRASE, VAULT_PASSPHRASE),
        Err(TransferError::Recovery(_))
    ));
    assert_eq!(
        listing(&dir),
        names(&[
            "source.lvault",
            "backup.age",
            "tampered.age",
            "truncated.age"
        ])
    );
}

#[test]
fn independent_fixture_is_only_structural() {
    // The Python-written fixture wraps `v1-structural.sqlite`, whose
    // encrypted fields are synthetic placeholders. The age layer
    // authenticates, and the inner snapshot must then be rejected. Its inner
    // vault is not unlockable, so it cannot be restored.
    let _guard = serial();
    let dir = test_dir("fixture");
    let package = dir.join("fixture.age");
    fs::write(&package, FIXTURE).unwrap();
    let verified = verify_package(&package, FIXTURE_PASSPHRASE, VAULT_PASSPHRASE);
    let restored = restore_vault(
        &package,
        FIXTURE_PASSPHRASE,
        VAULT_PASSPHRASE,
        &dir.join("restored.lvault"),
        PROFILE,
    );
    eprintln!("fixture verify: {verified:?}");
    eprintln!("fixture restore: {restored:?}");
    // Storage accepts the snapshot's schema and rows; unlocking rejects the
    // placeholder sealed manifest as public data before any key derivation.
    let expected = Err(TransferError::Vault(VaultError::Format(
        FormatError::WrongFormat,
    )));
    assert_eq!(verified, expected);
    assert_eq!(restored, expected);
    assert_eq!(listing(&dir), names(&["fixture.age"]));
    assert_eq!(fs::read(&package).unwrap(), FIXTURE);
}

#[test]
fn restored_vault_survives_a_committed_passphrase_change() {
    let _guard = serial();
    let (dir, _, package, records) = exported("passphrase-change");
    let restored = dir.join("restored.lvault");
    restore_vault(
        &package,
        RECOVERY_PASSPHRASE,
        VAULT_PASSPHRASE,
        &restored,
        PROFILE,
    )
    .unwrap();
    {
        let mut store = VaultStore::open(&restored).unwrap();
        let base = store.load().unwrap();
        let session = UnlockedVault::unlock(&base, VAULT_PASSPHRASE).unwrap();
        let staged = session
            .change_passphrase(&base, VAULT_PASSPHRASE, NEW_VAULT_PASSPHRASE, PROFILE)
            .unwrap();
        store.commit(&base, &staged.snapshot).unwrap();
    }
    assert_eq!(
        read_every(&restored, NEW_VAULT_PASSPHRASE).0,
        sorted_contents(&records)
    );
    let snapshot = VaultStore::open(&restored).unwrap().load().unwrap();
    assert_eq!(
        UnlockedVault::unlock(&snapshot, VAULT_PASSPHRASE).map(drop),
        Err(VaultError::UnlockFailed)
    );

    // The restored vault exports and verifies under its new passphrase.
    let second = dir.join("second.age");
    let summary = export_vault(
        &restored,
        NEW_VAULT_PASSPHRASE,
        RECOVERY_PASSPHRASE,
        &second,
    )
    .unwrap();
    assert_eq!(summary.vault_id, snapshot.header.vault_id);
    assert_eq!(
        verify_package(&second, RECOVERY_PASSPHRASE, NEW_VAULT_PASSPHRASE),
        Ok(summary)
    );
}

#[test]
fn sidecar_named_destinations_are_refused_before_any_work() {
    let dir = test_dir("reserved-names");
    let missing_vault = dir.join("missing.lvault");
    let missing_package = dir.join("missing.age");
    for name in ["v.lvault-journal", "v.lvault-wal", "v.lvault-shm"] {
        let target = dir.join(name);
        assert_eq!(
            export_vault(
                &missing_vault,
                VAULT_PASSPHRASE,
                RECOVERY_PASSPHRASE,
                &target
            ),
            Err(TransferError::Storage(StorageError::ReservedName))
        );
        assert_eq!(
            restore_vault(
                &missing_package,
                FIXTURE_PASSPHRASE,
                VAULT_PASSPHRASE,
                &target,
                PROFILE,
            ),
            Err(TransferError::Storage(StorageError::ReservedName))
        );
    }
    assert_eq!(listing(&dir), names(&[]));
}

#[test]
fn restore_rejects_an_invalid_profile_before_reading_the_package() {
    let dir = test_dir("restore-profile");
    let invalid = KdfProfile {
        memory_kib: 1024,
        passes: 1,
        lanes: 1,
    };
    let result = restore_vault(
        &dir.join("missing.age"),
        FIXTURE_PASSPHRASE,
        VAULT_PASSPHRASE,
        &dir.join("restored.lvault"),
        invalid,
    );
    assert!(
        matches!(result, Err(TransferError::Vault(VaultError::Format(_)))),
        "{result:?}"
    );
    assert_eq!(listing(&dir), names(&[]));
}
