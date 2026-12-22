//! File permissions of new vaults and backups, and the advisory broad-access
//! check. All vault contents are synthetic.

mod common;

use common::{TestDir, fixture};
use vault_storage::{VaultStore, broad_access_warning};

/// Unix vaults are created 0600, which the check accepts; widening the mode
/// is reported.
#[cfg(unix)]
#[test]
fn unix_check_reports_group_or_other_access() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new("permissions-unix");
    let path = dir.join("vault.lvault");
    drop(VaultStore::create(&path, &fixture().snapshot).unwrap());
    assert_eq!(broad_access_warning(&path).unwrap(), None);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let warning = broad_access_warning(&path).unwrap().unwrap();
    assert!(warning.contains("0644"), "{warning}");
}

#[cfg(windows)]
mod windows {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use super::*;
    use vault_storage::set_hard_links_disabled_for_tests;

    fn icacls() -> PathBuf {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        PathBuf::from(root).join("System32").join("icacls.exe")
    }

    /// The human-readable `icacls` listing, for the test log.
    fn listing(path: &Path) -> String {
        let output = Command::new(icacls()).arg(path).output().unwrap();
        assert!(output.status.success());
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// The SDDL access control list, through `icacls /save`.
    fn sddl(path: &Path, scratch: &Path) -> String {
        let out = scratch.join(format!(
            "acl-{}.txt",
            path.file_name().unwrap().to_string_lossy()
        ));
        let _ = fs::remove_file(&out);
        let status = Command::new(icacls())
            .arg(path)
            .arg("/save")
            .arg(&out)
            .output()
            .unwrap()
            .status;
        assert!(status.success());
        let bytes = fs::read(&out).unwrap();
        fs::remove_file(&out).unwrap();
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        String::from_utf16(&units)
            .unwrap()
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with("D:"))
            .unwrap()
            .to_owned()
    }

    fn run(args: &[&str]) {
        let output = Command::new(icacls()).args(args).output().unwrap();
        assert!(
            output.status.success(),
            "icacls {args:?}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    /// The current user's SID, from `whoami /user`.
    fn user_sid() -> String {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let whoami = PathBuf::from(root).join("System32").join("whoami.exe");
        let output = Command::new(whoami)
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let text = String::from_utf8_lossy(&output.stdout);
        let sid = text.trim().rsplit(',').next().unwrap().trim_matches('"');
        assert!(sid.starts_with("S-1-"), "{text}");
        sid.to_owned()
    }

    /// Vaults and backups get exactly the access control list that any new
    /// file in the directory inherits: storage widens nothing. The observed
    /// lists are printed for the test evidence.
    #[test]
    fn vault_files_inherit_the_directory_acl_unchanged() {
        let dir = TestDir::new("permissions-inherit");
        let scratch = TestDir::new("permissions-inherit-scratch");
        let path = dir.join("vault.lvault");
        let store = VaultStore::create(&path, &fixture().snapshot).unwrap();
        store.backup_to(&dir.join("linked.lvault")).unwrap();
        set_hard_links_disabled_for_tests(true);
        let copied = store.backup_to(&dir.join("copied.lvault"));
        set_hard_links_disabled_for_tests(false);
        copied.unwrap();
        drop(store);
        let control = dir.join("control.bin");
        fs::write(&control, b"synthetic control file").unwrap();

        println!("directory:\n{}", listing(dir.path()));
        println!("directory SDDL: {}", sddl(dir.path(), scratch.path()));
        let expected = sddl(&control, scratch.path());
        println!("control file SDDL: {expected}");
        let expected_warning = broad_access_warning(&control).unwrap();
        println!("control file warning: {expected_warning:?}");
        for name in ["vault.lvault", "linked.lvault", "copied.lvault"] {
            let file = dir.join(name);
            println!("{name}:\n{}", listing(&file));
            assert_eq!(sddl(&file, scratch.path()), expected, "{name}");
            assert_eq!(broad_access_warning(&file).unwrap(), expected_warning);
        }
    }

    /// In a directory that grants only the current user access, a new vault
    /// grants nobody else access, and broad grants added afterwards are
    /// reported.
    #[test]
    fn restricted_directory_yields_a_private_vault_and_broad_grants_are_reported() {
        let dir = TestDir::new("permissions-private");
        let scratch = TestDir::new("permissions-private-scratch");
        let private = dir.join("private");
        fs::create_dir(&private).unwrap();
        let sid = user_sid();
        let private_arg = private.to_str().unwrap();
        run(&[
            private_arg,
            "/inheritance:r",
            "/grant:r",
            &format!("*{sid}:(OI)(CI)F"),
        ]);

        let path = private.join("vault.lvault");
        drop(VaultStore::create(&path, &fixture().snapshot).unwrap());
        println!("private vault:\n{}", listing(&path));
        let acl = sddl(&path, scratch.path());
        println!("private vault SDDL: {acl}");
        // SDDL writes well-known accounts by alias: the built-in
        // Administrator (relative identifier 500), which hosted runners use,
        // appears as `LA` rather than its full SID.
        let owner = if sid.ends_with("-500") {
            "LA"
        } else {
            sid.as_str()
        };
        assert_eq!(acl, format!("D:AI(A;ID;FA;;;{owner})"));
        assert_eq!(broad_access_warning(&path).unwrap(), None);

        let path_arg = path.to_str().unwrap();
        run(&[path_arg, "/grant", "*S-1-1-0:(R)"]);
        let warning = broad_access_warning(&path).unwrap().unwrap();
        assert_eq!(warning, "readable by Everyone");
        run(&[path_arg, "/grant", "*S-1-5-32-545:(RX)"]);
        let warning = broad_access_warning(&path).unwrap().unwrap();
        assert_eq!(warning, "readable by Everyone, BUILTIN\\Users");
        // Write-only access is not read access.
        run(&[path_arg, "/remove:g", "*S-1-1-0", "*S-1-5-32-545"]);
        run(&[path_arg, "/grant", "*S-1-5-11:(W)"]);
        assert_eq!(broad_access_warning(&path).unwrap(), None);

        // Restore inheritable access so the test directory can be removed.
        run(&[private_arg, "/reset", "/t", "/q"]);
        assert_eq!(
            broad_access_warning(&dir.join("missing.lvault")).unwrap_err(),
            vault_storage::StorageError::NotFound
        );
    }
}
