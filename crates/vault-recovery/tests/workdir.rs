//! Working directory placement, read-only package media, and explicit
//! cleanup of leftover working directories. All data is synthetic.

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use vault_core::{KdfProfile, UnlockedVault};
use vault_recovery::{
    Stage, TransferError, export_vault, find_work_dirs, remove_work_dir, restore_vault,
    set_stage_hook_for_tests, verify_package,
};
use vault_storage::VaultStore;

const VAULT_PASSPHRASE: &[u8] = b"synthetic workdir vault passphrase";
const RECOVERY_PASSPHRASE: &[u8] = b"synthetic workdir recovery passphrase";
const PROFILE: KdfProfile = KdfProfile::V1_MINIMUM;
const WORK_NAME: &str = ".lvault-00000001-00000002-00000003.lvtmp";

static SERIAL: Mutex<()> = Mutex::new(());
static DIRS: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static SEEN: RefCell<Vec<(Stage, PathBuf)>> = const { RefCell::new(Vec::new()) };
}

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn test_dir(name: &str) -> PathBuf {
    let count = DIRS.fetch_add(1, Ordering::Relaxed);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("workdir-{name}-{}-{count}", std::process::id()));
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

fn source_vault(path: &Path) {
    let staged = UnlockedVault::create(VAULT_PASSPHRASE, PROFILE).unwrap();
    let (_, next) = staged
        .session
        .insert_record(&staged.snapshot, b"synthetic workdir record")
        .unwrap();
    drop(VaultStore::create(path, &next.snapshot).unwrap());
}

fn record_stage(stage: Stage, work: &Path) {
    SEEN.with(|seen| seen.borrow_mut().push((stage, work.to_path_buf())));
}

/// Take the stages seen since the last call.
fn take_seen() -> Vec<(Stage, PathBuf)> {
    SEEN.with(|seen| seen.borrow_mut().drain(..).collect())
}

fn parents(seen: &[(Stage, PathBuf)]) -> Vec<PathBuf> {
    seen.iter()
        .map(|(_, work)| work.parent().unwrap().to_path_buf())
        .collect()
}

#[test]
fn working_directories_sit_next_to_the_target_or_destination() {
    let _guard = serial();
    let source_dir = test_dir("placement-source");
    let out = test_dir("placement-out");
    let vault = source_dir.join("source.lvault");
    let package = source_dir.join("backup.age");
    let destination = out.join("restored.lvault");
    source_vault(&vault);
    set_stage_hook_for_tests(Some(record_stage));

    export_vault(&vault, VAULT_PASSPHRASE, RECOVERY_PASSPHRASE, &package).unwrap();
    let seen = take_seen();
    assert_eq!(seen.len(), 5, "{seen:?}");
    assert!(parents(&seen).iter().all(|parent| parent == &source_dir));

    verify_package(&package, RECOVERY_PASSPHRASE, VAULT_PASSPHRASE).unwrap();
    let seen = take_seen();
    assert_eq!(
        seen.iter().map(|(stage, _)| *stage).collect::<Vec<_>>(),
        [Stage::OpenWorkDirCreated, Stage::OpenDecrypting]
    );
    assert!(parents(&seen).iter().all(|parent| parent == &source_dir));

    restore_vault(
        &package,
        RECOVERY_PASSPHRASE,
        VAULT_PASSPHRASE,
        &destination,
        PROFILE,
    )
    .unwrap();
    let seen = take_seen();
    set_stage_hook_for_tests(None);
    assert_eq!(
        seen.iter().map(|(stage, _)| *stage).collect::<Vec<_>>(),
        [
            Stage::OpenWorkDirCreated,
            Stage::OpenDecrypting,
            Stage::RestoreVaultStaged,
            Stage::RestorePublished
        ]
    );
    // Restore stages next to the destination, never next to the package.
    assert!(parents(&seen).iter().all(|parent| parent == &out));
    assert!(find_work_dirs(&out).unwrap().is_empty());
    assert!(find_work_dirs(&source_dir).unwrap().is_empty());
    assert_eq!(listing(&out), ["restored.lvault"]);
    assert_eq!(listing(&source_dir), ["backup.age", "source.lvault"]);
}

/// Restores write permission on drop, so cleanup works after a failure.
struct Writable(Vec<PathBuf>);

impl Drop for Writable {
    fn drop(&mut self) {
        for path in &self.0 {
            if let Ok(metadata) = fs::metadata(path) {
                let mut permissions = metadata.permissions();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    permissions.set_mode(if metadata.is_dir() { 0o700 } else { 0o600 });
                }
                #[cfg(not(unix))]
                #[allow(clippy::permissions_set_readonly_false)]
                permissions.set_readonly(false);
                let _ = fs::set_permissions(path, permissions);
            }
        }
    }
}

/// Make the package and its directory read-only. Returns whether creating a
/// file in the directory is now refused, which is what read-only media do.
fn make_read_only(dir: &Path, package: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(package, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o500)).unwrap();
    }
    #[cfg(not(unix))]
    {
        for path in [package, dir] {
            let mut permissions = fs::metadata(path).unwrap().permissions();
            permissions.set_readonly(true);
            fs::set_permissions(path, permissions).unwrap();
        }
    }
    let probe = dir.join("probe");
    match fs::File::create(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            false
        }
        Err(_) => true,
    }
}

/// On Unix the package directory is mode 0500, which refuses new files for
/// any user but root, so this shows restore from a directory it cannot
/// write. Windows ignores the read-only attribute on directories for file
/// creation, so there the test shows only that a read-only package file
/// restores and that nothing is written next to it; real read-only media
/// are not simulated.
#[test]
fn restore_reads_a_package_from_a_read_only_directory() {
    let _guard = serial();
    let media = test_dir("read-only-media");
    let out = test_dir("read-only-out");
    let vault = out.join("source.lvault");
    let package = media.join("backup.age");
    source_vault(&vault);
    export_vault(&vault, VAULT_PASSPHRASE, RECOVERY_PASSPHRASE, &package).unwrap();
    let bytes = fs::read(&package).unwrap();

    let guard = Writable(vec![media.clone(), package.clone()]);
    let enforced = make_read_only(&media, &package);
    if enforced {
        eprintln!("package directory refuses new files");
        // Verification still stages next to the package, so it fails here.
        assert!(matches!(
            verify_package(&package, RECOVERY_PASSPHRASE, VAULT_PASSPHRASE),
            Err(TransferError::Io(_))
        ));
    } else {
        eprintln!(
            "NOT ENFORCED: the package directory still accepts new files \
             (Windows directory attribute, or running as root)"
        );
    }
    let destination = out.join("restored.lvault");
    let summary = restore_vault(
        &package,
        RECOVERY_PASSPHRASE,
        VAULT_PASSPHRASE,
        &destination,
        PROFILE,
    )
    .unwrap();
    assert_eq!(summary.records, 1);
    assert_eq!(listing(&media), ["backup.age"]);
    assert_eq!(fs::read(&package).unwrap(), bytes);
    drop(guard);
    assert_eq!(listing(&out), ["restored.lvault", "source.lvault"]);
    #[cfg(unix)]
    assert!(enforced || is_root(), "0500 must refuse a non-root user");
}

#[cfg(unix)]
fn is_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    // A file this process creates is owned by its effective user.
    let dir = test_dir("uid");
    let probe = dir.join("probe");
    fs::write(&probe, b"").unwrap();
    fs::metadata(&probe).unwrap().uid() == 0
}

fn work_dir_with(parent: &Path, name: &str, files: &[&str]) -> PathBuf {
    let work = parent.join(name);
    fs::create_dir(&work).unwrap();
    for file in files {
        fs::write(work.join(file), b"synthetic leftover").unwrap();
    }
    work
}

#[test]
fn cleanup_removes_only_exact_working_directories() {
    let dir = test_dir("cleanup");
    let known = work_dir_with(
        &dir,
        WORK_NAME,
        &[
            "snapshot.sqlite",
            "snapshot.sqlite-journal",
            "package.age",
            "vault.lvault",
            "vault.lvault-journal",
            ".vault.lvault.lvault-tmp-4242-0badcafe-17.tmp",
            ".vault.lvault.lvault-tmp-4242-0badcafe-17.tmp-journal",
        ],
    );
    let empty = work_dir_with(&dir, ".lvault-0000000a-0000000b-0000000c.lvtmp", &[]);
    let unexpected = work_dir_with(
        &dir,
        ".lvault-00000004-00000005-00000006.lvtmp",
        &["snapshot.sqlite", "notes.txt"],
    );
    let nested = work_dir_with(&dir, ".lvault-00000007-00000008-00000009.lvtmp", &[]);
    fs::create_dir(nested.join("snapshot.sqlite")).unwrap();
    // Names outside the pattern, including the pattern used before it was
    // fixed, are never listed or removed.
    let near = work_dir_with(&dir, ".lvault-1-2-3.lvtmp", &["snapshot.sqlite"]);
    let old = work_dir_with(&dir, ".backup.age.123-0000abcd-4.lvtmp", &["package.age"]);
    let file = dir.join(".lvault-0000000d-0000000e-0000000f.lvtmp");
    fs::write(&file, b"synthetic file").unwrap();

    let mut expected = vec![
        known.clone(),
        empty.clone(),
        unexpected.clone(),
        nested.clone(),
    ];
    expected.sort();
    assert_eq!(find_work_dirs(&dir).unwrap(), expected);

    for refused in [&unexpected, &nested, &near, &old, &file] {
        assert_eq!(remove_work_dir(refused), Err(TransferError::NotAWorkDir));
    }
    assert_eq!(listing(&unexpected), ["notes.txt", "snapshot.sqlite"]);
    assert!(nested.join("snapshot.sqlite").is_dir());
    assert_eq!(listing(&near), ["snapshot.sqlite"]);
    assert!(file.is_file());

    remove_work_dir(&known).unwrap();
    remove_work_dir(&empty).unwrap();
    assert!(!known.exists() && !empty.exists());
    assert_eq!(
        remove_work_dir(&known),
        Err(TransferError::Io(std::io::ErrorKind::NotFound))
    );
    let mut remaining = vec![unexpected, nested];
    remaining.sort();
    assert_eq!(find_work_dirs(&dir).unwrap(), remaining);
    assert!(matches!(
        find_work_dirs(&dir.join("missing")),
        Err(TransferError::Io(_))
    ));
}

#[cfg(unix)]
fn link_dir(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn link_dir(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_dir(target, link)
}

#[cfg(unix)]
fn link_file(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn link_file(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_file(target, link)
}

/// Windows needs Developer Mode or a privilege to create symbolic links;
/// without it this test reports that it was skipped.
#[test]
fn cleanup_never_follows_links() {
    let dir = test_dir("links");
    let elsewhere = test_dir("links-target");
    let outside = elsewhere.join("snapshot.sqlite");
    fs::write(&outside, b"synthetic file outside").unwrap();

    let dir_link = dir.join(WORK_NAME);
    if let Err(error) = link_dir(&elsewhere, &dir_link) {
        eprintln!("SKIPPED: cannot create a directory link: {error}");
        return;
    }
    assert!(find_work_dirs(&dir).unwrap().is_empty());
    assert_eq!(remove_work_dir(&dir_link), Err(TransferError::NotAWorkDir));
    assert_eq!(fs::read(&outside).unwrap(), b"synthetic file outside");

    let work = work_dir_with(&dir, ".lvault-00000004-00000005-00000006.lvtmp", &[]);
    if let Err(error) = link_file(&outside, &work.join("snapshot.sqlite")) {
        eprintln!("SKIPPED: cannot create a file link: {error}");
        return;
    }
    assert_eq!(find_work_dirs(&dir).unwrap(), std::slice::from_ref(&work));
    assert_eq!(remove_work_dir(&work), Err(TransferError::NotAWorkDir));
    assert_eq!(fs::read(&outside).unwrap(), b"synthetic file outside");
    assert!(work.join("snapshot.sqlite").exists());
}

/// Junctions need no privilege on Windows, so this runs without Developer
/// Mode. It skips only if `mklink /J` itself fails.
#[cfg(windows)]
#[test]
fn cleanup_never_follows_junctions() {
    let dir = test_dir("junctions");
    let elsewhere = test_dir("junctions-target");
    let outside = elsewhere.join("snapshot.sqlite");
    fs::write(&outside, b"synthetic file outside").unwrap();
    let junction = dir.join(WORK_NAME);
    let status = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(&junction)
        .arg(&elsewhere)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    if !status.success() {
        eprintln!("SKIPPED: mklink /J failed");
        return;
    }
    assert!(junction.join("snapshot.sqlite").exists());
    assert!(find_work_dirs(&dir).unwrap().is_empty());
    assert_eq!(remove_work_dir(&junction), Err(TransferError::NotAWorkDir));
    assert_eq!(fs::read(&outside).unwrap(), b"synthetic file outside");
    fs::remove_dir(&junction).unwrap();
}
