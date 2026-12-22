//! Advisory checks for vault files that other local users can read.

use std::path::Path;

use crate::StorageError;

/// Report whether other local users may be able to read the file at `path`.
///
/// This is advisory only. It is not a protection: it reads the permissions at
/// one moment, they can change right after (time of check to time of use),
/// and it does not change them. Vault contents are encrypted either way; the
/// check exists so a diagnostic command can point out broad access.
///
/// On Unix, any permission bit for the group or for other users is reported.
/// On Windows, the discretionary access control list is read with the
/// system's `icacls.exe` and its locale-independent SDDL form is parsed. An
/// allow entry that applies to the file itself and grants read access to
/// Everyone, Authenticated Users, `BUILTIN\Users`, Guests, Anonymous Logon,
/// or Interactive users is reported. Deny entries are ignored, so the result
/// can overstate access, never understate it for those groups. Access through
/// other groups or individual accounts is not evaluated. On other platforms
/// the function returns `Ok(None)`.
///
/// # Errors
///
/// Returns [`StorageError::NotFound`] for a missing file and
/// [`StorageError::Io`] if the permissions cannot be read, including when
/// `icacls.exe` fails or produces output that cannot be parsed.
#[doc(hidden)]
pub fn broad_access_warning(path: &Path) -> Result<Option<String>, StorageError> {
    imp::broad_access_warning(path)
}

#[cfg(unix)]
mod imp {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use crate::StorageError;

    pub(super) fn broad_access_warning(path: &Path) -> Result<Option<String>, StorageError> {
        let mode = fs::metadata(path)?.permissions().mode() & 0o777;
        if mode & 0o077 == 0 {
            return Ok(None);
        }
        Ok(Some(format!(
            "group or other users have access (mode {mode:04o}); expected 0600"
        )))
    }
}

#[cfg(windows)]
mod imp {
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::StorageError;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Well-known broad groups, by SDDL alias and by SID string.
    const BROAD: [(&str, &str, &str); 6] = [
        ("WD", "S-1-1-0", "Everyone"),
        ("AU", "S-1-5-11", "Authenticated Users"),
        ("BU", "S-1-5-32-545", "BUILTIN\\Users"),
        ("BG", "S-1-5-32-546", "BUILTIN\\Guests"),
        ("AN", "S-1-5-7", "Anonymous Logon"),
        ("IU", "S-1-5-4", "Interactive"),
    ];

    pub(super) fn broad_access_warning(path: &Path) -> Result<Option<String>, StorageError> {
        let sddl = file_sddl(path)?;
        let groups = broad_readers(&sddl).ok_or(StorageError::Io(io::ErrorKind::InvalidData))?;
        if groups.is_empty() {
            return Ok(None);
        }
        Ok(Some(format!("readable by {}", groups.join(", "))))
    }

    /// The SDDL form of the file's access control list, as `icacls /save`
    /// writes it, into a fresh private directory under the temporary
    /// directory.
    pub(super) fn file_sddl(path: &Path) -> Result<String, StorageError> {
        // A missing file is reported as such rather than as a tool failure.
        fs::symlink_metadata(path)?;
        let path = std::path::absolute(path)?;
        let scratch = std::env::temp_dir().join(format!(
            "lvault-acl-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&scratch)?;
        let output = scratch.join("acl.txt");
        let result = run_icacls(&path, &output).and_then(|()| read_utf16(&output));
        let _ = fs::remove_dir_all(&scratch);
        let saved = result?;
        // The file holds the file name on the first line and the SDDL on the
        // second.
        saved
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with("D:"))
            .map(str::to_owned)
            .ok_or(StorageError::Io(io::ErrorKind::InvalidData))
    }

    fn icacls() -> PathBuf {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        PathBuf::from(root).join("System32").join("icacls.exe")
    }

    fn run_icacls(path: &Path, output: &Path) -> Result<(), StorageError> {
        let status = Command::new(icacls())
            .arg(path)
            .arg("/save")
            .arg(output)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(StorageError::Io(io::ErrorKind::Other))
        }
    }

    fn read_utf16(path: &Path) -> Result<String, StorageError> {
        let bytes = fs::read(path)?;
        if bytes.len() % 2 != 0 || bytes.len() > 1024 * 1024 {
            return Err(StorageError::Io(io::ErrorKind::InvalidData));
        }
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        String::from_utf16(&units).map_err(|_| StorageError::Io(io::ErrorKind::InvalidData))
    }

    /// The broad groups that an allow entry of the DACL grants read access
    /// on the object itself, in table order. `None` if the DACL cannot be
    /// parsed.
    pub(super) fn broad_readers(sddl: &str) -> Option<Vec<&'static str>> {
        let dacl = sddl.strip_prefix("D:")?;
        // A SACL, if present, follows the DACL. SIDs never contain "S:".
        let dacl = dacl.split("S:").next()?;
        let aces = &dacl[dacl.find('(').unwrap_or(dacl.len())..];
        let mut groups = Vec::new();
        let mut rest = aces;
        while let Some(open) = rest.find('(') {
            let close = rest[open..].find(')')? + open;
            let fields: Vec<&str> = rest[open + 1..close].split(';').collect();
            rest = &rest[close + 1..];
            let [kind, flags, rights, _, _, sid, ..] = fields.as_slice() else {
                return None;
            };
            let allow = matches!(*kind, "A" | "OA" | "XA" | "ZA");
            // Inherit-only entries apply to children, not to this object.
            if !allow || has_flag(flags, "IO") || !grants_read(rights) {
                continue;
            }
            if let Some((_, _, name)) = BROAD
                .iter()
                .find(|(alias, string, _)| sid.eq_ignore_ascii_case(alias) || sid == string)
                && !groups.contains(name)
            {
                groups.push(*name);
            }
        }
        // Report in the fixed table order, whatever the ACE order.
        groups.sort_by_key(|name| BROAD.iter().position(|(_, _, known)| known == name));
        Some(groups)
    }

    fn has_flag(flags: &str, flag: &str) -> bool {
        flags
            .as_bytes()
            .chunks(2)
            .any(|pair| pair == flag.as_bytes())
    }

    /// Whether an SDDL rights field includes reading the file's data.
    fn grants_read(rights: &str) -> bool {
        const FILE_READ_DATA: u32 = 0x1;
        const GENERIC_ALL: u32 = 0x1000_0000;
        const GENERIC_READ: u32 = 0x8000_0000;
        if let Some(hex) = rights
            .strip_prefix("0x")
            .or_else(|| rights.strip_prefix("0X"))
        {
            // An unparsable mask is treated as granting read.
            return u32::from_str_radix(hex, 16).map_or(true, |mask| {
                mask & (FILE_READ_DATA | GENERIC_ALL | GENERIC_READ) != 0
            });
        }
        // Two-letter codes. `CC` is bit 0x1, which for files is read data.
        rights
            .as_bytes()
            .chunks(2)
            .any(|code| matches!(code, b"FA" | b"FR" | b"GA" | b"GR" | b"CC"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_broad_read_entries() {
            let owner_only = "D:PAI(A;;FA;;;S-1-5-21-1-2-3-1001)(A;;FA;;;SY)(A;;FA;;;BA)";
            assert_eq!(broad_readers(owner_only), Some(vec![]));
            let users = "D:AI(A;ID;0x1200a9;;;BU)(A;ID;FA;;;SY)";
            assert_eq!(broad_readers(users), Some(vec!["BUILTIN\\Users"]));
            let everyone = "D:(A;;GR;;;AU)(A;;FR;;;S-1-1-0)(A;;CCSW;;;WD)";
            assert_eq!(
                broad_readers(everyone),
                Some(vec!["Everyone", "Authenticated Users"])
            );
            // Write-only, deny, and inherit-only entries grant no read here.
            let other = "D:(A;;0x100116;;;WD)(D;;FA;;;BU)(A;OICIIO;FA;;;AU)S:(AU;SA;FA;;;WD)";
            assert_eq!(broad_readers(other), Some(vec![]));
            assert_eq!(broad_readers("O:SYG:SY"), None);
            assert_eq!(broad_readers("D:(A;;FA"), None);
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use std::path::Path;

    use crate::StorageError;

    #[allow(clippy::unnecessary_wraps)]
    pub(super) fn broad_access_warning(_path: &Path) -> Result<Option<String>, StorageError> {
        Ok(None)
    }
}
