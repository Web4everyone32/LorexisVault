//! A process killed part of the way through export or restore leaves its
//! inputs unchanged, publishes nothing partial, and leaves only a working
//! directory that [`find_work_dirs`] reports and [`remove_work_dir`] removes.
//!
//! The test re-runs its own binary as a child with an environment variable.
//! The child sets the library's stage hook to abort the process at one
//! [`Stage`]; the library itself reads no environment variable. All
//! passphrases and contents are synthetic.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

use vault_core::{KdfProfile, UnlockedVault};
use vault_recovery::{
    Stage, TransferError, export_vault, find_work_dirs, remove_work_dir, restore_vault,
    set_stage_hook_for_tests, verify_package,
};
use vault_storage::VaultStore;

const VAULT_PASSPHRASE: &[u8] = b"synthetic interrupted vault passphrase";
const RECOVERY_PASSPHRASE: &[u8] = b"synthetic interrupted recovery passphrase";
const MARKER: &[u8] = b"SYNTHETIC-INTERRUPTED-MARKER-41c9";
const PROFILE: KdfProfile = KdfProfile::V1_MINIMUM;
/// Records and their size, chosen so the snapshot spans several 64 KiB
/// STREAM chunks and the first staged write is a strict prefix.
const RECORDS: usize = 6;
const RECORD_BYTES: usize = 40 * 1024;

const CHILD_ENV: &str = "LVAULT_RECOVERY_INTERRUPTED_CHILD";
const RESTORE_TEST: &str = "restore_killed_at_each_stage_leaves_only_detectable_leftovers";
const EXPORT_TEST: &str = "export_killed_at_each_stage_publishes_nothing_partial";

static SERIAL: Mutex<()> = Mutex::new(());
static DIRS: AtomicU64 = AtomicU64::new(0);
static TARGET: OnceLock<Stage> = OnceLock::new();

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn test_dir(name: &str) -> PathBuf {
    let count = DIRS.fetch_add(1, Ordering::Relaxed);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("interrupted-{name}-{}-{count}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Synthetic record contents: the marker, the index, and filler.
fn record(index: usize) -> Vec<u8> {
    let mut contents = MARKER.to_vec();
    contents.extend_from_slice(format!(" record {index} ").as_bytes());
    contents.resize(RECORD_BYTES, b'a' + u8::try_from(index % 26).unwrap());
    contents
}

fn expected_contents() -> Vec<Vec<u8>> {
    let mut contents: Vec<Vec<u8>> = (0..RECORDS).map(record).collect();
    contents.sort();
    contents
}

fn source_vault(path: &Path) {
    let staged = UnlockedVault::create(VAULT_PASSPHRASE, PROFILE).unwrap();
    let mut snapshot = staged.snapshot;
    let mut session = staged.session;
    for index in 0..RECORDS {
        let (_, next) = session.insert_record(&snapshot, &record(index)).unwrap();
        snapshot = next.snapshot;
        session = next.session;
    }
    drop(VaultStore::create(path, &snapshot).unwrap());
}

/// Unlock the vault at `path`, authenticate it, and return its sorted
/// contents.
fn read_every(path: &Path) -> Vec<Vec<u8>> {
    let snapshot = VaultStore::open(path).unwrap().load().unwrap();
    let session = UnlockedVault::unlock(&snapshot, VAULT_PASSPHRASE).unwrap();
    session.verify_all(&snapshot).unwrap();
    let mut contents: Vec<Vec<u8>> = snapshot
        .records
        .iter()
        .map(|row| {
            session
                .read_record(&snapshot, &row.record_id)
                .unwrap()
                .expose_secret()
                .to_vec()
        })
        .collect();
    contents.sort();
    contents
}

fn stage_name(stage: Stage) -> &'static str {
    match stage {
        Stage::ExportWorkDirCreated => "export-workdir",
        Stage::ExportSnapshotTaken => "export-snapshot",
        Stage::ExportEncrypting => "export-encrypting",
        Stage::ExportBeforePublish => "export-before-publish",
        Stage::ExportPublished => "export-published",
        Stage::OpenWorkDirCreated => "open-workdir",
        Stage::OpenDecrypting => "open-decrypting",
        Stage::RestoreVaultStaged => "restore-vault-staged",
        Stage::RestorePublished => "restore-published",
        other => panic!("unnamed stage {other:?}"),
    }
}

const ALL_STAGES: [Stage; 9] = [
    Stage::ExportWorkDirCreated,
    Stage::ExportSnapshotTaken,
    Stage::ExportEncrypting,
    Stage::ExportBeforePublish,
    Stage::ExportPublished,
    Stage::OpenWorkDirCreated,
    Stage::OpenDecrypting,
    Stage::RestoreVaultStaged,
    Stage::RestorePublished,
];

fn parse_stage(name: &str) -> Stage {
    ALL_STAGES
        .into_iter()
        .find(|stage| stage_name(*stage) == name)
        .unwrap()
}

fn abort_at_target(stage: Stage, _work: &Path) {
    if TARGET.get() == Some(&stage) {
        std::process::abort();
    }
}

/// Child side: run one operation with the hook armed. Reaching the end
/// means the stage was never hit, which the parent reports.
fn child(value: &str) -> ! {
    let fields: Vec<&str> = value.split('|').collect();
    let [stage, first, second] = fields[..] else {
        panic!("malformed child arguments");
    };
    TARGET.set(parse_stage(stage)).unwrap();
    set_stage_hook_for_tests(Some(abort_at_target));
    if stage.starts_with("export") {
        let _ = export_vault(
            Path::new(first),
            VAULT_PASSPHRASE,
            RECOVERY_PASSPHRASE,
            Path::new(second),
        );
    } else {
        let _ = restore_vault(
            Path::new(first),
            RECOVERY_PASSPHRASE,
            VAULT_PASSPHRASE,
            Path::new(second),
            PROFILE,
        );
    }
    // Exit code 3, distinct from a panic (101) and from an abort.
    std::process::exit(3);
}

/// Run the child for `test` and require that it aborted.
fn run_child(test: &str, stage: Stage, first: &Path, second: &Path) {
    let status = Command::new(env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(
            CHILD_ENV,
            format!(
                "{}|{}|{}",
                stage_name(stage),
                first.to_str().unwrap(),
                second.to_str().unwrap()
            ),
        )
        .status()
        .unwrap();
    assert!(!status.success(), "{stage:?}: the child must not succeed");
    assert_ne!(
        status.code(),
        Some(3),
        "{stage:?}: the child finished without reaching the stage"
    );
    assert_ne!(status.code(), Some(101), "{stage:?}: the child panicked");
}

/// The one working directory left in `dir`, with its sorted file names.
fn single_leftover(dir: &Path, stage: Stage) -> (PathBuf, Vec<String>) {
    let found = find_work_dirs(dir).unwrap();
    assert_eq!(found.len(), 1, "{stage:?}: {:?}", listing(dir));
    let work = found.into_iter().next().unwrap();
    let names = listing(&work);
    (work, names)
}

#[test]
fn restore_killed_at_each_stage_leaves_only_detectable_leftovers() {
    if let Some(value) = env::var_os(CHILD_ENV) {
        child(&value.into_string().unwrap());
    }
    let _guard = serial();
    let source_dir = test_dir("restore-source");
    let vault = source_dir.join("source.lvault");
    let package = source_dir.join("backup.age");
    source_vault(&vault);
    export_vault(&vault, VAULT_PASSPHRASE, RECOVERY_PASSPHRASE, &package).unwrap();
    let package_bytes = fs::read(&package).unwrap();
    let source_listing = listing(&source_dir);
    // The decrypted snapshot is the package less its header and tags.
    let snapshot_len = fs::metadata(&vault).unwrap().len();
    assert!(snapshot_len > 2 * 64 * 1024, "{snapshot_len}");

    for stage in [
        Stage::OpenWorkDirCreated,
        Stage::OpenDecrypting,
        Stage::RestoreVaultStaged,
        Stage::RestorePublished,
    ] {
        let out = test_dir(stage_name(stage));
        let destination = out.join("restored.lvault");
        run_child(RESTORE_TEST, stage, &package, &destination);

        // The package and its directory are untouched.
        assert_eq!(fs::read(&package).unwrap(), package_bytes, "{stage:?}");
        assert_eq!(listing(&source_dir), source_listing, "{stage:?}");

        let (work, names) = single_leftover(&out, stage);
        match stage {
            Stage::OpenWorkDirCreated => assert!(names.is_empty(), "{names:?}"),
            Stage::OpenDecrypting => {
                assert_eq!(names, ["snapshot.sqlite"]);
                let staged = fs::read(work.join("snapshot.sqlite")).unwrap();
                // A strict, unauthenticated prefix of the snapshot, whose
                // records are still encrypted.
                assert!(!staged.is_empty() && (staged.len() as u64) < snapshot_len);
                assert!(!contains(&staged, MARKER));
            }
            _ => assert_eq!(names, ["vault.lvault"], "{stage:?}"),
        }
        if stage == Stage::RestorePublished {
            // The vault is published only after it was verified, so a
            // destination that exists is complete and opens.
            assert_eq!(read_every(&destination), expected_contents());
            assert_eq!(
                restore_vault(
                    &package,
                    RECOVERY_PASSPHRASE,
                    VAULT_PASSPHRASE,
                    &destination,
                    PROFILE
                ),
                Err(TransferError::AlreadyExists)
            );
        } else {
            assert!(!destination.exists(), "{stage:?}: {:?}", listing(&out));
            // A leftover does not block a new restore to the same path.
            restore_vault(
                &package,
                RECOVERY_PASSPHRASE,
                VAULT_PASSPHRASE,
                &destination,
                PROFILE,
            )
            .unwrap();
            assert_eq!(read_every(&destination), expected_contents());
        }
        // The leftover is still the only one, and explicit cleanup removes it.
        assert_eq!(find_work_dirs(&out).unwrap(), [work.clone()]);
        remove_work_dir(&work).unwrap();
        assert!(find_work_dirs(&out).unwrap().is_empty());
        assert_eq!(listing(&out), ["restored.lvault"], "{stage:?}");
    }
}

#[test]
fn export_killed_at_each_stage_publishes_nothing_partial() {
    if let Some(value) = env::var_os(CHILD_ENV) {
        child(&value.into_string().unwrap());
    }
    let _guard = serial();
    for stage in [
        Stage::ExportWorkDirCreated,
        Stage::ExportSnapshotTaken,
        Stage::ExportEncrypting,
        Stage::ExportBeforePublish,
        Stage::ExportPublished,
    ] {
        let dir = test_dir(stage_name(stage));
        let vault = dir.join("source.lvault");
        let package = dir.join("backup.age");
        source_vault(&vault);
        let vault_bytes = fs::read(&vault).unwrap();
        run_child(EXPORT_TEST, stage, &vault, &package);

        // The source vault is unchanged byte for byte and still opens.
        assert_eq!(fs::read(&vault).unwrap(), vault_bytes, "{stage:?}");
        assert_eq!(read_every(&vault), expected_contents());

        let (work, names) = single_leftover(&dir, stage);
        let expected: &[&str] = match stage {
            Stage::ExportWorkDirCreated => &[],
            Stage::ExportSnapshotTaken => &["snapshot.sqlite"],
            _ => &["package.age", "snapshot.sqlite"],
        };
        assert_eq!(names, expected, "{stage:?}");
        if stage == Stage::ExportEncrypting {
            let staged = fs::read(work.join("package.age")).unwrap();
            assert!(staged.starts_with(b"age-encryption.org/v1\n"));
            assert!((staged.len() as u64) < fs::metadata(&vault).unwrap().len());
        }
        if stage == Stage::ExportPublished {
            // Published by a hard link after the read-back check: complete.
            let summary =
                verify_package(&package, RECOVERY_PASSPHRASE, VAULT_PASSPHRASE).unwrap();
            assert_eq!(summary.records, RECORDS);
        } else {
            assert!(!package.exists(), "{stage:?}: {:?}", listing(&dir));
        }
        remove_work_dir(&work).unwrap();
        let mut remaining = vec!["source.lvault"];
        if stage == Stage::ExportPublished {
            remaining.insert(0, "backup.age");
        }
        assert_eq!(listing(&dir), remaining, "{stage:?}");
    }
}
