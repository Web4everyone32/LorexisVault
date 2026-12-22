//! Encrypted export, verification, and restore of whole vault files.
//!
//! [`export_vault`] writes a v1 recovery package from a vault the caller can
//! unlock, [`verify_package`] authenticates a package and the vault inside
//! it, and [`restore_vault`] turns a package into a new, separate vault.
//!
//! Every intermediate file lives in a private working directory created with
//! exclusive semantics next to the package. It holds the SQLite snapshot,
//! whose records are still COSE-encrypted, and the unpublished package. The
//! directory is treated as sensitive and removed on every path, including
//! errors, by a drop guard. Packages and vaults are published without
//! replacing an existing file.
//!
//! # Why restore re-keys
//!
//! A restored vault receives a fresh vault identifier, vault key, initial key
//! generation, fresh record identifiers, and passphrase slot through
//! [`vault_core::UnlockedVault::rekey_into_new_vault`]. A package is a
//! point-in-time copy that may be old. Re-keying ensures that a restored copy
//! can never continue, overwrite, or impersonate the identity and key lineage
//! of the live vault it came from, and that two restores of one package never
//! share key state. Re-keying does not provide rollback protection: a valid
//! old package still restores its old records, and nothing here can tell
//! whether a newer package or vault exists.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use vault_core::{KdfProfile, UnlockedVault, VaultError};
use vault_format::MAX_RECOVERY_HEADER_BYTES;
use vault_format::v1::{VaultId, VaultSnapshot, validate_argon2id};
use vault_storage::{StorageError, VaultStore};

use crate::{RecoveryError, decrypt_package, encrypt_package};

/// Bounds shared by the recovery and vault passphrase profiles.
const MAX_PASSPHRASE_BYTES: usize = 1024;
/// Attempts to find an unused working directory name.
const WORKDIR_ATTEMPTS: u32 = 16;
/// Comparison buffer size.
const BUFFER_BYTES: usize = 64 * 1024;
/// SQLite sidecars that could later attach to a file at a path.
const SIDECARS: [&str; 3] = ["-journal", "-wal", "-shm"];

static WORKDIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// An export, verification, or restore failed.
///
/// Messages never contain passphrases, record contents, or library messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TransferError {
    /// The package or destination vault, or one of its SQLite sidecars,
    /// already exists.
    AlreadyExists,
    /// The recovery package layer failed.
    Recovery(RecoveryError),
    /// The vault storage layer failed.
    Storage(StorageError),
    /// The vault could not be unlocked or authenticated.
    Vault(VaultError),
    /// A file system operation failed, or a written package did not read
    /// back as the snapshot it was made from.
    Io(ErrorKind),
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists => f.write_str("the target file already exists"),
            Self::Recovery(error) => write!(f, "recovery package error: {error}"),
            Self::Storage(error) => write!(f, "vault storage error: {error}"),
            Self::Vault(error) => write!(f, "vault error: {error}"),
            Self::Io(kind) => write!(f, "file system error: {kind}"),
        }
    }
}

impl std::error::Error for TransferError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Recovery(error) => Some(error),
            Self::Storage(error) => Some(error),
            Self::Vault(error) => Some(error),
            _ => None,
        }
    }
}

impl From<RecoveryError> for TransferError {
    fn from(error: RecoveryError) -> Self {
        Self::Recovery(error)
    }
}

impl From<StorageError> for TransferError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<VaultError> for TransferError {
    fn from(error: VaultError) -> Self {
        Self::Vault(error)
    }
}

impl From<io::Error> for TransferError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            ErrorKind::AlreadyExists => Self::AlreadyExists,
            kind => Self::Io(kind),
        }
    }
}

/// Public facts about an authenticated vault and its package.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PackageSummary {
    /// The authenticated vault identifier.
    pub vault_id: VaultId,
    /// The authenticated active key generation.
    pub generation: NonZeroU64,
    /// The number of authenticated records.
    pub records: usize,
    /// The length of the recovery package in bytes.
    pub package_len: u64,
}

impl PackageSummary {
    fn new(snapshot: &VaultSnapshot, package_len: u64) -> Self {
        Self {
            vault_id: snapshot.header.vault_id,
            generation: snapshot.header.active_generation,
            records: snapshot.records.len(),
            package_len,
        }
    }
}

/// Export the vault at `vault_path` as a recovery package at `package_path`.
///
/// A consistent snapshot is taken with the SQLite backup API, unlocked with
/// `vault_passphrase`, and every record is authenticated, so a package is
/// never written from a vault the caller cannot open. The snapshot is then
/// encrypted under `recovery_passphrase`, flushed, decrypted again and
/// compared byte for byte with the snapshot, and published without replacing
/// any file. All intermediate files are removed on every path.
///
/// # Errors
///
/// Returns [`TransferError::AlreadyExists`] if `package_path` or one of its
/// SQLite sidecars exists, checked before any key derivation,
/// [`TransferError::Recovery`] for an invalid recovery passphrase or package
/// failure, [`TransferError::Vault`] if the vault does not unlock or
/// authenticate, [`TransferError::Storage`] for an unreadable vault, and
/// [`TransferError::Io`] for file system failures or a package that does not
/// read back as its snapshot.
pub fn export_vault(
    vault_path: &Path,
    vault_passphrase: &[u8],
    recovery_passphrase: &[u8],
    package_path: &Path,
) -> Result<PackageSummary, TransferError> {
    refuse_existing(package_path)?;
    check_passphrase(recovery_passphrase).map_err(|()| RecoveryError::InvalidPassphrase)?;
    check_passphrase(vault_passphrase).map_err(|()| VaultError::InvalidPassphrase)?;

    let work = WorkDir::new(package_path)?;
    let snapshot_path = work.file("snapshot.sqlite");
    let staged_package = work.file("package.age");

    {
        let source = VaultStore::open(vault_path)?;
        source.backup_to(&snapshot_path)?;
    }
    let snapshot = {
        let store = VaultStore::open_untrusted_snapshot(&snapshot_path)?;
        let snapshot = store.load()?;
        let session = UnlockedVault::unlock(&snapshot, vault_passphrase)?;
        session.verify_all(&snapshot)?;
        snapshot
    };

    {
        let mut input = File::open(&snapshot_path)?;
        let output = create_private(&staged_package)?;
        let writer = encrypt_package(recovery_passphrase, &mut input, BufWriter::new(output))?;
        let output = writer.into_inner().map_err(|error| error.into_error())?;
        output.sync_all()?;
    }

    let package_len = check_package_matches(&staged_package, recovery_passphrase, &snapshot_path)?;
    publish(&staged_package, package_path)?;
    drop(work);
    Ok(PackageSummary::new(&snapshot, package_len))
}

/// Authenticate the package at `package_path` and the vault inside it.
///
/// The package header is preflighted before any key derivation, the payload
/// is decrypted through its authenticated final chunk into a private staging
/// file next to the package, and the staged snapshot is opened read-only,
/// unlocked with `vault_passphrase`, and every record is authenticated. The
/// staging file is removed on every path. The package is never modified.
///
/// # Errors
///
/// Returns [`TransferError::Recovery`] for a wrong recovery passphrase or a
/// malformed, altered, or truncated package, [`TransferError::Storage`] for
/// an inner file outside the v1 snapshot profile, [`TransferError::Vault`]
/// for a wrong vault passphrase or unauthenticated vault data, and
/// [`TransferError::Io`] for file system failures.
pub fn verify_package(
    package_path: &Path,
    recovery_passphrase: &[u8],
    vault_passphrase: &[u8],
) -> Result<PackageSummary, TransferError> {
    let opened = open_package(package_path, recovery_passphrase, vault_passphrase)?;
    let summary = PackageSummary::new(&opened.snapshot, opened.package_len);
    drop(opened);
    Ok(summary)
}

/// Restore the package at `package_path` as a new vault at `destination`.
///
/// The package and its vault are authenticated as in [`verify_package`].
/// The records are then re-encrypted into a new vault with a fresh vault
/// identifier, vault key, initial generation, and passphrase slot derived
/// from `vault_passphrase` with `profile`; see the module documentation for
/// why. The new vault is created without replacing any file, reopened,
/// unlocked, and fully authenticated before this returns. A destination that
/// fails that check is removed. Returns the summary of the new vault with
/// the length of the source package.
///
/// No rollback protection is provided: an old valid package restores its old
/// records.
///
/// # Errors
///
/// Returns [`TransferError::AlreadyExists`] if `destination` or one of its
/// SQLite sidecars exists, checked before the package is read, and the
/// errors of [`verify_package`] otherwise.
pub fn restore_vault(
    package_path: &Path,
    recovery_passphrase: &[u8],
    vault_passphrase: &[u8],
    destination: &Path,
    profile: KdfProfile,
) -> Result<PackageSummary, TransferError> {
    refuse_existing(destination)?;
    // Reject an invalid profile before the scrypt and Argon2id work.
    validate_argon2id(profile.memory_kib, profile.passes, profile.lanes)
        .map_err(|error| TransferError::Vault(VaultError::Format(error)))?;
    let opened = open_package(package_path, recovery_passphrase, vault_passphrase)?;
    let staged =
        opened
            .session
            .rekey_into_new_vault(&opened.snapshot, vault_passphrase, profile)?;
    let package_len = opened.package_len;
    drop(opened);

    let created = match VaultStore::create(destination, &staged.snapshot) {
        Ok(store) => store,
        Err(StorageError::AlreadyExists) => return Err(TransferError::AlreadyExists),
        Err(error) => return Err(error.into()),
    };
    drop(created);
    drop(staged);
    match check_restored(destination, vault_passphrase) {
        Ok(snapshot) => Ok(PackageSummary::new(&snapshot, package_len)),
        // Another process holds the new vault open, so it is in use: keep it
        // rather than delete a file someone else is working with.
        Err(error @ TransferError::Storage(StorageError::Busy)) => Err(error),
        Err(error) => {
            // The destination did not exist before this call and no other
            // process holds it, so the file at that path is the one just
            // created.
            remove_with_sidecars(destination);
            Err(error)
        }
    }
}

/// Reopen a restored vault and authenticate every record.
fn check_restored(path: &Path, vault_passphrase: &[u8]) -> Result<VaultSnapshot, TransferError> {
    let store = VaultStore::open(path)?;
    let snapshot = store.load()?;
    drop(store);
    let session = UnlockedVault::unlock(&snapshot, vault_passphrase)?;
    session.verify_all(&snapshot)?;
    Ok(snapshot)
}

/// An authenticated package with its unlocked vault.
struct OpenedPackage {
    snapshot: VaultSnapshot,
    session: UnlockedVault,
    package_len: u64,
}

/// Decrypt a package into private staging and authenticate its vault. The
/// staging directory is removed before this returns, on every path.
fn open_package(
    package_path: &Path,
    recovery_passphrase: &[u8],
    vault_passphrase: &[u8],
) -> Result<OpenedPackage, TransferError> {
    check_passphrase(recovery_passphrase).map_err(|()| RecoveryError::InvalidPassphrase)?;
    check_passphrase(vault_passphrase).map_err(|()| VaultError::InvalidPassphrase)?;
    let mut package = File::open(package_path)?;
    let work = WorkDir::new(package_path)?;
    let staging = work.file("snapshot.sqlite");
    let package_len = {
        let output = create_private(&staging)?;
        let (output, package_len) = decrypt_from(&mut package, recovery_passphrase, output)?;
        output.sync_all()?;
        package_len
    };
    drop(package);
    let (snapshot, session) = {
        let store = VaultStore::open_untrusted_snapshot(&staging)?;
        let snapshot = store.load()?;
        drop(store);
        let session = UnlockedVault::unlock(&snapshot, vault_passphrase)?;
        session.verify_all(&snapshot)?;
        (snapshot, session)
    };
    drop(work);
    Ok(OpenedPackage {
        snapshot,
        session,
        package_len,
    })
}

/// Decrypt the package read from `package` into `output`. The prefix, the
/// length, and the payload all come from this one handle. Returns `output`
/// and the package length.
fn decrypt_from<W: Write>(
    package: &mut File,
    recovery_passphrase: &[u8],
    output: W,
) -> Result<(W, u64), TransferError> {
    let metadata = package.metadata()?;
    if !metadata.is_file() {
        return Err(TransferError::Io(ErrorKind::InvalidInput));
    }
    let package_len = metadata.len();
    let mut prefix = Vec::with_capacity(MAX_RECOVERY_HEADER_BYTES);
    (&*package)
        .take(MAX_RECOVERY_HEADER_BYTES as u64)
        .read_to_end(&mut prefix)?;
    package.seek(SeekFrom::Start(0))?;
    let (output, _) =
        decrypt_package(recovery_passphrase, &prefix, package_len, &*package, output)?;
    Ok((output, package_len))
}

/// Decrypt the unpublished package and require it to equal the snapshot.
/// Returns the package length.
fn check_package_matches(
    package_path: &Path,
    recovery_passphrase: &[u8],
    snapshot_path: &Path,
) -> Result<u64, TransferError> {
    let mut package = File::open(package_path)?;
    let compare = CompareWriter {
        expected: File::open(snapshot_path)?,
        buf: vec![0; BUFFER_BYTES],
        mismatch: false,
    };
    let (mut compare, package_len) = match decrypt_from(&mut package, recovery_passphrase, compare)
    {
        Ok(result) => result,
        Err(TransferError::Recovery(RecoveryError::Io(ErrorKind::InvalidData))) => {
            return Err(TransferError::Io(ErrorKind::InvalidData));
        }
        Err(error) => return Err(error),
    };
    if compare.mismatch || !compare.at_end()? {
        return Err(TransferError::Io(ErrorKind::InvalidData));
    }
    Ok(package_len)
}

/// A writer that compares everything written with the bytes of a file and
/// never stores them.
struct CompareWriter<R> {
    expected: R,
    buf: Vec<u8>,
    mismatch: bool,
}

impl<R: Read> CompareWriter<R> {
    /// Whether the expected file has no bytes left.
    fn at_end(&mut self) -> io::Result<bool> {
        let mut probe = [0; 1];
        Ok(read_full(&mut self.expected, &mut probe)? == 0)
    }
}

impl<R: Read> Write for CompareWriter<R> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let len = data.len().min(self.buf.len());
        let read = read_full(&mut self.expected, &mut self.buf[..len])?;
        if read != len || self.buf[..len] != data[..len] {
            self.mismatch = true;
            return Err(io::Error::from(ErrorKind::InvalidData));
        }
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Fill `buf` unless EOF comes first. Returns the bytes read.
fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// Publish `staged` at `target` without replacing an existing file.
///
/// Uses a hard link where the file system allows it. Otherwise copies into a
/// newly created file, flushes it, and reads it back; a copy that fails is
/// removed.
fn publish(staged: &Path, target: &Path) -> Result<(), TransferError> {
    refuse_existing(target)?;
    match fs::hard_link(staged, target) {
        Ok(()) => return sync_parent(target),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            return Err(TransferError::AlreadyExists);
        }
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::Unsupported | ErrorKind::PermissionDenied | ErrorKind::CrossesDevices
            ) => {}
        Err(error) => return Err(error.into()),
    }
    let mut output = create_private(target)?;
    let result = copy_and_check(staged, &mut output, target);
    drop(output);
    if result.is_err() {
        // The file at `target` was created exclusively above.
        let _ = fs::remove_file(target);
        return result;
    }
    sync_parent(target)
}

/// Copy `staged` into `output`, flush it, and compare `target` with `staged`.
fn copy_and_check(staged: &Path, output: &mut File, target: &Path) -> Result<(), TransferError> {
    io::copy(&mut File::open(staged)?, output)?;
    output.sync_all()?;
    let mut expected = File::open(staged)?;
    let mut actual = File::open(target)?;
    let mut left = vec![0; BUFFER_BYTES];
    let mut right = vec![0; BUFFER_BYTES];
    loop {
        let a = read_full(&mut expected, &mut left)?;
        let b = read_full(&mut actual, &mut right)?;
        if a != b || left[..a] != right[..b] {
            return Err(TransferError::Io(ErrorKind::InvalidData));
        }
        if a == 0 {
            return Ok(());
        }
    }
}

/// Validate the passphrase bounds shared by both profiles before any work.
fn check_passphrase(bytes: &[u8]) -> Result<(), ()> {
    if bytes.is_empty() || bytes.len() > MAX_PASSPHRASE_BYTES || std::str::from_utf8(bytes).is_err()
    {
        return Err(());
    }
    Ok(())
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(suffix);
    PathBuf::from(name)
}

fn exists(path: &Path) -> Result<bool, TransferError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(TransferError::Io(error.kind())),
    }
}

/// Refuse a path that exists or has a SQLite sidecar that could later apply
/// to a new file at that path.
fn refuse_existing(path: &Path) -> Result<(), TransferError> {
    if vault_storage::has_reserved_suffix(path) {
        return Err(TransferError::Storage(StorageError::ReservedName));
    }
    if exists(path)? {
        return Err(TransferError::AlreadyExists);
    }
    for suffix in SIDECARS {
        if exists(&sidecar(path, suffix))? {
            return Err(TransferError::AlreadyExists);
        }
    }
    Ok(())
}

fn remove_with_sidecars(path: &Path) {
    for suffix in SIDECARS {
        let _ = fs::remove_file(sidecar(path, suffix));
    }
    let _ = fs::remove_file(path);
}

/// Create a new file that only the owner can read, where supported.
fn create_private(path: &Path) -> Result<File, TransferError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> Result<(), TransferError> {
    File::open(parent_of(path))?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> Result<(), TransferError> {
    // Windows has no portable directory flush through the standard library.
    // NTFS journals the link metadata.
    Ok(())
}

/// A private working directory next to a target path, removed with
/// everything in it when dropped.
struct WorkDir {
    path: PathBuf,
}

impl WorkDir {
    fn new(target: &Path) -> Result<Self, TransferError> {
        let parent = parent_of(target);
        let name = target
            .file_name()
            .ok_or(TransferError::Io(ErrorKind::InvalidInput))?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.subsec_nanos());
        for _ in 0..WORKDIR_ATTEMPTS {
            let count = WORKDIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut dir_name = OsString::from(".");
            dir_name.push(name);
            dir_name.push(format!(".{}-{nanos:08x}-{count}.lvtmp", std::process::id()));
            let path = parent.join(dir_name);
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

    fn file(&self, name: &str) -> PathBuf {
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
    fn errors_display_without_data() {
        for error in [
            TransferError::AlreadyExists,
            TransferError::Recovery(RecoveryError::DecryptionFailed),
            TransferError::Storage(StorageError::NotFound),
            TransferError::Vault(VaultError::UnlockFailed),
            TransferError::Io(ErrorKind::PermissionDenied),
        ] {
            assert!(!error.to_string().is_empty());
        }
    }

    #[test]
    fn passphrase_bounds_match_both_profiles() {
        assert!(check_passphrase(b"").is_err());
        assert!(check_passphrase(&[0xff]).is_err());
        assert!(check_passphrase(&[b'a'; MAX_PASSPHRASE_BYTES + 1]).is_err());
        assert!(check_passphrase(&[b'a'; MAX_PASSPHRASE_BYTES]).is_ok());
    }

    #[test]
    fn compare_writer_detects_short_extra_and_different_bytes() {
        let writer = |expected: &'static [u8]| CompareWriter {
            expected,
            buf: vec![0; 8],
            mismatch: false,
        };
        let mut short = writer(b"abc");
        assert!(short.write_all(b"ab").is_ok());
        assert!(!short.at_end().unwrap());
        let mut exact = writer(b"abc");
        assert!(exact.write_all(b"abc").is_ok());
        assert!(exact.at_end().unwrap());
        let mut different = writer(b"abc");
        assert!(different.write_all(b"abd").is_err());
        assert!(different.mismatch);
        let mut extra = writer(b"abc");
        assert!(extra.write_all(b"abcd").is_err());
        assert!(extra.mismatch);
    }
}
