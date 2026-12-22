//! Names of temporary files and the cleanup of leftovers after a crash.
//!
//! [`VaultStore::create`] and [`VaultStore::backup_to`] stage their output in
//! a sibling named `.<name>.lvault-tmp-<pid>-<nanos>-<counter>.tmp`, where
//! `<name>` is the destination's file name, `<pid>` and `<counter>` are
//! decimal, and `<nanos>` is exactly eight lowercase hexadecimal digits.
//! SQLite may add a `-journal` sidecar to that name. Both are removed when
//! the call ends, but a crash or a killed process can leave them behind.
//!
//! Nothing here runs automatically. A caller such as a `doctor` command lists
//! leftovers and removes them on request.

use std::ffi::{OsStr, OsString};
use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::{StorageError, VaultStore};

/// The marker that identifies LorexisVault temporary files.
const MARKER: &str = ".lvault-tmp-";
const SUFFIX: &str = ".tmp";
const JOURNAL: &str = "-journal";

/// The default minimum age, measured from the last modification, before a
/// temporary file counts as stale.
///
/// A temporary file is not locked during the whole of a create or backup:
/// between closing the staged database and publishing it, the file is only
/// read. A slow volume can stretch that window to minutes for a large vault,
/// so the default leaves ample margin.
pub const STALE_TEMPORARY_MIN_AGE: Duration = Duration::from_secs(60 * 60);

/// The temporary file name for a destination named `target`.
pub(crate) fn temp_name(target: &OsStr, pid: u32, nanos: u32, count: u64) -> OsString {
    let mut name = OsString::from(".");
    name.push(target);
    name.push(format!("{MARKER}{pid}-{nanos:08x}-{count}{SUFFIX}"));
    name
}

/// A file name that matches the temporary pattern, split into the
/// destination name it was staged for and whether it is a journal sidecar.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct TempName<'a> {
    pub(crate) target: &'a str,
    pub(crate) journal: bool,
}

/// Parse a file name against the exact temporary pattern. The destination
/// name may contain dots and dashes, so the fixed fields are taken from the
/// right.
pub(crate) fn parse_temp_name(name: &str) -> Option<TempName<'_>> {
    let (base, journal) = match name.strip_suffix(JOURNAL) {
        Some(base) => (base, true),
        None => (name, false),
    };
    let rest = base.strip_suffix(SUFFIX)?;
    let (rest, count) = rest.rsplit_once('-')?;
    let (rest, nanos) = rest.rsplit_once('-')?;
    let (rest, pid) = rest.rsplit_once('-')?;
    let decimal = |field: &str| {
        !field.is_empty() && field.len() <= 20 && field.bytes().all(|b| b.is_ascii_digit())
    };
    let hex = nanos.len() == 8
        && nanos
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !decimal(count) || !decimal(pid) || !hex {
        return None;
    }
    // `rest` ends just before the dash after the marker's last character.
    let marker = MARKER.strip_suffix('-').unwrap_or(MARKER);
    let target = rest.strip_suffix(marker)?.strip_prefix('.')?;
    if target.is_empty() {
        return None;
    }
    Some(TempName { target, journal })
}

impl VaultStore {
    /// List leftover temporary files of this crate.
    ///
    /// If `path` is a directory, every leftover in it is listed. Otherwise
    /// `path` is taken as a vault or backup path, which need not exist, and
    /// only the leftovers
    /// staged for that file name in its parent directory are listed. A file
    /// is listed only if its name matches the exact temporary pattern, it is
    /// a regular file and not a link, it was last modified at least `min_age`
    /// ago, and, on Windows, no process has it open. Destination names that
    /// are not valid UTF-8 are never matched. Use
    /// [`STALE_TEMPORARY_MIN_AGE`] unless the caller knows that no
    /// LorexisVault process is writing in the directory.
    ///
    /// The result is advisory: a file can change between this call and any
    /// later action on it.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] if the directory does not exist and
    /// I/O errors if it cannot be read.
    pub fn stale_temporaries(path: &Path, min_age: Duration) -> Result<Vec<PathBuf>, StorageError> {
        // The vault path need not exist: a crash during create leaves only
        // the temporary file.
        let is_dir = match fs::metadata(path) {
            Ok(metadata) => metadata.is_dir(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        let (dir, target) = if is_dir {
            (path, None)
        } else {
            let dir = match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => Path::new("."),
            };
            let name = path
                .file_name()
                .ok_or(StorageError::Io(io::ErrorKind::InvalidInput))?;
            (dir, Some(name))
        };
        let mut found = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some(parsed) = file_name.to_str().and_then(parse_temp_name) else {
                continue;
            };
            if target.is_some_and(|target| target != OsStr::new(parsed.target)) {
                continue;
            }
            let path = entry.path();
            // A concurrent create or backup may remove its temporary file at
            // any moment; such an entry is simply gone.
            let stale = fs::symlink_metadata(&path)
                .map_err(StorageError::from)
                .and_then(|metadata| is_stale(&path, &metadata, min_age));
            match stale {
                Ok(true) => found.push(path),
                Ok(false) | Err(StorageError::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        found.sort();
        Ok(found)
    }

    /// Remove one leftover temporary file reported by
    /// [`Self::stale_temporaries`].
    ///
    /// The checks of that function are repeated immediately before removal:
    /// the name must match the exact pattern, the file must be a regular file
    /// and not a link, it must have been modified at least `min_age` ago, and
    /// on Windows no process may have it open. A temporary file and its
    /// `-journal` sidecar are listed and removed separately. The checks
    /// narrow but cannot close the window in which another process could
    /// replace or reopen the file.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] with [`io::ErrorKind::InvalidInput`] for
    /// a name outside the pattern or a path that is not a regular file,
    /// [`StorageError::Busy`] for a file that is too recent or open,
    /// [`StorageError::NotFound`] for a missing file, and I/O errors
    /// otherwise.
    pub fn remove_stale_temporary(path: &Path, min_age: Duration) -> Result<(), StorageError> {
        let matches = path
            .file_name()
            .and_then(OsStr::to_str)
            .and_then(parse_temp_name)
            .is_some();
        if !matches {
            return Err(StorageError::Io(io::ErrorKind::InvalidInput));
        }
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file() {
            return Err(StorageError::Io(io::ErrorKind::InvalidInput));
        }
        if !is_stale(path, &metadata, min_age)? {
            return Err(StorageError::Busy);
        }
        fs::remove_file(path)?;
        Ok(())
    }
}

/// Whether a matching entry is a regular file old enough and not in use.
fn is_stale(path: &Path, metadata: &Metadata, min_age: Duration) -> Result<bool, StorageError> {
    if !metadata.is_file() {
        return Ok(false);
    }
    // A modification time in the future counts as recent.
    let age = SystemTime::now()
        .duration_since(metadata.modified()?)
        .unwrap_or(Duration::ZERO);
    if age < min_age {
        return Ok(false);
    }
    Ok(!in_use(path)?)
}

/// Whether another handle has the file open. Windows reports a sharing
/// violation for an exclusive open while any other handle exists.
#[cfg(windows)]
fn in_use(path: &Path) -> Result<bool, StorageError> {
    use std::os::windows::fs::OpenOptionsExt;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    match fs::OpenOptions::new().read(true).share_mode(0).open(path) {
        Ok(_) => Ok(false),
        Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => Ok(true),
        Err(error) => Err(error.into()),
    }
}

/// Unix offers no safe, lock-neutral way to see whether another process has a
/// file open: probing SQLite's POSIX locks from this process could release
/// locks that this process holds on the same file. Only the age check
/// applies.
#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps)]
fn in_use(_path: &Path) -> Result<bool, StorageError> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_names_parse_back() {
        for target in [
            "vault.lvault",
            "a",
            "my.vault-2024.lvault",
            "x.lvault-tmp-1",
        ] {
            let name = temp_name(OsStr::new(target), 4242, 0x0abc_def0, 7);
            let name = name.to_str().unwrap();
            assert_eq!(
                parse_temp_name(name),
                Some(TempName {
                    target,
                    journal: false
                }),
                "{name}"
            );
            let journal = format!("{name}-journal");
            assert_eq!(
                parse_temp_name(&journal),
                Some(TempName {
                    target,
                    journal: true
                })
            );
        }
        assert_eq!(
            temp_name(OsStr::new("vault.lvault"), 1, 0, 0),
            OsStr::new(".vault.lvault.lvault-tmp-1-00000000-0.tmp")
        );
    }

    #[test]
    fn other_names_never_parse() {
        for name in [
            "vault.lvault",
            "vault.lvault-journal",
            // The pattern before this change, and near misses.
            ".vault.lvault.4242-0abcdef0-7.tmp",
            ".vault.lvault.lvault-tmp-4242-0abcdef0-7",
            ".vault.lvault.lvault-tmp-4242-0ABCDEF0-7.tmp",
            ".vault.lvault.lvault-tmp-4242-abcdef0-7.tmp",
            ".vault.lvault.lvault-tmp-4242-0abcdef00-7.tmp",
            ".vault.lvault.lvault-tmp--0abcdef0-7.tmp",
            ".vault.lvault.lvault-tmp-42x2-0abcdef0-7.tmp",
            ".vault.lvault.lvault-tmp-4242-0abcdef0-.tmp",
            ".vault.lvault.lvault-tmp-4242-0abcdef0-7.tmp-wal",
            ".vault.lvault.lvault-tmp-4242-0abcdef0-7.tmp.bak",
            "vault.lvault.lvault-tmp-4242-0abcdef0-7.tmp",
            "..lvault-tmp-4242-0abcdef0-7.tmp",
            ".vault.lvault-tmp-4242-0abcdef0-7.tmp.tmp",
            "",
        ] {
            assert_eq!(parse_temp_name(name), None, "{name}");
        }
    }
}
