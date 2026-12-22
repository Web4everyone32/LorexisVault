//! Private working directories for export and restore, and the explicit
//! cleanup of directories that an interrupted process left behind.
//!
//! # Name pattern
//!
//! A working directory is named `.lvault-PPPPPPPP-NNNNNNNN-CCCCCCCC.lvtmp`,
//! where each group is exactly eight lowercase hexadecimal digits: the
//! creating process identifier, the sub-second clock in nanoseconds, and a
//! per-process counter. It is created with exclusive semantics, owner-only on
//! Unix, in the directory that holds the export target or the restore
//! destination (for [`crate::verify_package`], the package).
//!
//! # Contents
//!
//! While an operation runs, the directory can hold only these files:
//!
//! - `snapshot.sqlite`: a SQLite snapshot whose records are still
//!   COSE-encrypted, or, mid-decryption, an unauthenticated prefix of one.
//!   Its schema, vault identifier, slot salt, Argon2id parameters, and
//!   wrapped key are readable without any passphrase.
//! - `package.age`: an unpublished, possibly incomplete recovery package.
//! - `vault.lvault`: a restored vault that has not been published yet.
//! - `-journal` sidecars of those files, which SQLite can leave when a
//!   process dies while writing one (reasoned from SQLite's rollback-journal
//!   behaviour, not observed in a test).
//! - The storage layer's temporary file for `vault.lvault`,
//!   `.vault.lvault.<pid>-<8 hex>-<counter>.tmp`, and its `-journal`.
//!
//! # Cleanup
//!
//! Every operation removes its own directory on success and on error. A
//! process that is killed cannot, so [`find_work_dirs`] lists leftovers and
//! [`remove_work_dir`] removes one. Nothing is deleted automatically: a
//! directory that matches the pattern may belong to an export or restore
//! that is still running in another process, so callers remove only when
//! they know that no such operation is running. Removal refuses links and
//! any directory holding a name outside the list above.

use std::cell::Cell;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::TransferError;

const PREFIX: &str = ".lvault-";
const SUFFIX: &str = ".lvtmp";
/// Attempts to find an unused working directory name.
const ATTEMPTS: u32 = 16;
/// Files an operation may leave in its working directory.
const KNOWN_FILES: [&str; 5] = [
    "snapshot.sqlite",
    "snapshot.sqlite-journal",
    "package.age",
    "vault.lvault",
    "vault.lvault-journal",
];

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Points inside export, verification, and restore where a test can stop.
///
/// This is a test seam, not part of the supported API.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Stage {
    /// Export created its working directory.
    ExportWorkDirCreated,
    /// Export wrote the SQLite snapshot.
    ExportSnapshotTaken,
    /// Export wrote the first bytes of the staged package.
    ExportEncrypting,
    /// Export checked the staged package and is about to publish it.
    ExportBeforePublish,
    /// Export published the package and has not removed its directory.
    ExportPublished,
    /// Verification or restore created its working directory.
    OpenWorkDirCreated,
    /// Decryption wrote the first plaintext bytes to staging.
    OpenDecrypting,
    /// Restore created the new vault in staging and has not verified it.
    RestoreVaultStaged,
    /// Restore published the verified vault and has not removed its
    /// directory.
    RestorePublished,
}

/// A stage callback that receives the working directory.
type StageHook = fn(Stage, &Path);

thread_local! {
    static HOOK: Cell<Option<StageHook>> = const { Cell::new(None) };
}

/// Call `hook` at each [`Stage`] reached on the calling thread, with the
/// working directory path, or stop calling one with `None`.
///
/// This is a test seam, not part of the supported API. The library reads no
/// environment variable; a test decides what the hook does, for example
/// aborting the process to simulate a crash.
#[doc(hidden)]
pub fn set_stage_hook_for_tests(hook: Option<fn(Stage, &Path)>) {
    HOOK.with(|cell| cell.set(hook));
}

/// Report `stage` to the test hook, if one is set.
pub(crate) fn reached(stage: Stage, work: &Path) {
    if let Some(hook) = HOOK.with(Cell::get) {
        hook(stage, work);
    }
}

/// A writer that reports a stage after its first successful write.
pub(crate) struct StageWriter<W> {
    inner: W,
    pending: Option<(Stage, PathBuf)>,
}

impl<W> StageWriter<W> {
    pub(crate) fn new(inner: W, stage: Stage, work: &WorkDir) -> Self {
        Self {
            inner,
            pending: Some((stage, work.path.clone())),
        }
    }

    pub(crate) fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for StageWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        if written > 0
            && let Some((stage, work)) = self.pending.take()
        {
            reached(stage, &work);
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub(crate) fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// The working directory name for one set of name fields.
fn work_dir_name(pid: u32, nanos: u32, count: u32) -> String {
    format!("{PREFIX}{pid:08x}-{nanos:08x}-{count:08x}{SUFFIX}")
}

/// Whether `text` is exactly `len` lowercase hexadecimal digits.
fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether `text` is one or more ASCII decimal digits.
fn is_decimal(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether `name` follows the working directory pattern exactly.
pub(crate) fn is_work_dir_name(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let Some(fields) = name
        .strip_prefix(PREFIX)
        .and_then(|rest| rest.strip_suffix(SUFFIX))
    else {
        return false;
    };
    let mut parts = fields.split('-');
    let groups: [Option<&str>; 4] = [parts.next(), parts.next(), parts.next(), parts.next()];
    matches!(
        groups,
        [Some(a), Some(b), Some(c), None] if is_hex(a, 8) && is_hex(b, 8) && is_hex(c, 8)
    )
}

/// Whether `name` is the storage layer's temporary name for `vault.lvault`,
/// `.vault.lvault.<pid>-<8 hex>-<counter>.tmp`, or its journal.
fn is_storage_temp_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".vault.lvault.") else {
        return false;
    };
    let Some(fields) = rest
        .strip_suffix(".tmp")
        .or_else(|| rest.strip_suffix(".tmp-journal"))
    else {
        return false;
    };
    let mut parts = fields.split('-');
    let groups: [Option<&str>; 4] = [parts.next(), parts.next(), parts.next(), parts.next()];
    matches!(
        groups,
        [Some(pid), Some(nanos), Some(count), None]
            if is_decimal(pid) && is_hex(nanos, 8) && is_decimal(count)
    )
}

/// Whether an operation may leave a file with this name.
fn is_known_file(name: &OsStr) -> bool {
    name.to_str()
        .is_some_and(|name| KNOWN_FILES.contains(&name) || is_storage_temp_name(name))
}

/// List working directories that export, verification, or restore left in
/// `directory`.
///
/// Returns the sorted paths of the entries whose names follow the exact
/// pattern in the module documentation and that are directories, not links
/// or junctions. Nothing is opened inside them and nothing is removed. A
/// listed directory may belong to an operation that is still running in
/// another process, or hold files that [`remove_work_dir`] refuses.
///
/// # Errors
///
/// Returns [`TransferError::Io`] if `directory` cannot be read.
pub fn find_work_dirs(directory: &Path) -> Result<Vec<PathBuf>, TransferError> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory).map_err(|error| TransferError::Io(error.kind()))? {
        let entry = entry.map_err(|error| TransferError::Io(error.kind()))?;
        if !is_work_dir_name(&entry.file_name()) {
            continue;
        }
        // `DirEntry::file_type` does not follow links.
        let kind = entry
            .file_type()
            .map_err(|error| TransferError::Io(error.kind()))?;
        if kind.is_dir() && !kind.is_symlink() {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

/// Remove one leftover working directory and the files in it.
///
/// `path` must name a directory, not a link or junction, whose name follows
/// the exact pattern, and every entry in it must be a regular file with one
/// of the names in the module documentation. Otherwise nothing is removed.
/// Each file is removed by name, which never follows a link, and the
/// directory is then removed only if it is empty.
///
/// Call this only when no export, verification, or restore is running: a
/// running operation would fail.
///
/// # Errors
///
/// Returns [`TransferError::NotAWorkDir`] if `path` does not qualify, and
/// [`TransferError::Io`] if it cannot be read or removed. A failure part of
/// the way through can leave some known files removed.
pub fn remove_work_dir(path: &Path) -> Result<(), TransferError> {
    let io = |error: io::Error| TransferError::Io(error.kind());
    if !path.file_name().is_some_and(is_work_dir_name) {
        return Err(TransferError::NotAWorkDir);
    }
    let real_dir = |path: &Path| -> Result<(), TransferError> {
        let kind = fs::symlink_metadata(path).map_err(io)?.file_type();
        if kind.is_dir() && !kind.is_symlink() {
            Ok(())
        } else {
            Err(TransferError::NotAWorkDir)
        }
    };
    real_dir(path)?;
    let mut files = Vec::new();
    for entry in fs::read_dir(path).map_err(io)? {
        let entry = entry.map_err(io)?;
        let kind = entry.file_type().map_err(io)?;
        if !kind.is_file() || kind.is_symlink() || !is_known_file(&entry.file_name()) {
            return Err(TransferError::NotAWorkDir);
        }
        files.push(entry.file_name());
    }
    // Shorten the window in which the directory could be swapped for a link.
    real_dir(path)?;
    for name in files {
        match fs::remove_file(path.join(name)) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(io(error)),
        }
    }
    // Fails if anything appeared after the listing.
    fs::remove_dir(path).map_err(io)
}

/// A private working directory next to a target path, removed with
/// everything in it when dropped.
pub(crate) struct WorkDir {
    path: PathBuf,
}

impl WorkDir {
    pub(crate) fn new(target: &Path) -> Result<Self, TransferError> {
        if target.file_name().is_none() {
            return Err(TransferError::Io(ErrorKind::InvalidInput));
        }
        let parent = parent_of(target);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.subsec_nanos());
        for _ in 0..ATTEMPTS {
            let count = COUNTER.fetch_add(1, Ordering::Relaxed);
            // The counter's low 32 bits; the clock and process identifier
            // separate names across processes and wraparound.
            let count = u32::try_from(count & u64::from(u32::MAX)).unwrap_or(0);
            let path = parent.join(work_dir_name(std::process::id(), nanos, count));
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                builder
            };
            #[cfg(not(unix))]
            let builder = fs::DirBuilder::new();
            match builder.create(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => return Err(TransferError::Io(error.kind())),
            }
        }
        Err(TransferError::Io(ErrorKind::AlreadyExists))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn file(&self, name: &str) -> PathBuf {
        debug_assert!(KNOWN_FILES.contains(&name));
        self.path.join(name)
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_names_match_the_pattern() {
        for (pid, nanos, count) in [(0, 0, 0), (1, 999_999_999, 7), (u32::MAX, 1, u32::MAX)] {
            let name = work_dir_name(pid, nanos, count);
            assert!(is_work_dir_name(OsStr::new(&name)), "{name}");
        }
    }

    #[test]
    fn near_miss_names_do_not_match() {
        for name in [
            ".lvault-00000001-00000002-00000003.lvtmp ",
            ".lvault-00000001-00000002-0000003.lvtmp",
            ".lvault-00000001-00000002-000000003.lvtmp",
            ".lvault-0000000G-00000002-00000003.lvtmp",
            ".lvault-0000000A-00000002-00000003.lvtmp",
            ".lvault-00000001-00000002-00000003-00000004.lvtmp",
            ".lvault-00000001-00000002.lvtmp",
            "lvault-00000001-00000002-00000003.lvtmp",
            ".lvault-00000001-00000002-00000003.tmp",
            ".backup.age.123-0000abcd-4.lvtmp",
            ".lvault-.lvtmp",
        ] {
            assert!(!is_work_dir_name(OsStr::new(name)), "{name}");
        }
    }

    #[test]
    fn known_files_are_exact() {
        for name in [
            "snapshot.sqlite",
            "package.age",
            "vault.lvault",
            "vault.lvault-journal",
            ".vault.lvault.4242-0badcafe-17.tmp",
            ".vault.lvault.4242-0badcafe-17.tmp-journal",
        ] {
            assert!(is_known_file(OsStr::new(name)), "{name}");
        }
        for name in [
            "snapshot.sqlite-wal",
            "vault.lvault-wal",
            "notes.txt",
            "Snapshot.sqlite",
            ".vault.lvault.4242-0badcafe-17.tmp-wal",
            ".vault.lvault.42x-0badcafe-17.tmp",
            ".vault.lvault.4242-badcafe-17.tmp",
            ".other.lvault.4242-0badcafe-17.tmp",
        ] {
            assert!(!is_known_file(OsStr::new(name)), "{name}");
        }
    }
}
