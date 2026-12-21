//! Versioned framing for the documented vault and recovery formats.
//!
//! The preflight checks inspect only public bytes. The [`v1`] module encodes
//! and strictly decodes the v1 COSE objects, authenticated contexts, and
//! manifest. Authentication itself belongs to the cryptographic adapter, and
//! SQLite access belongs to the storage layer.

use std::fmt;

mod cbor;
mod recovery;
pub mod v1;

pub use recovery::{
    MAX_RECOVERY_HEADER_BYTES, MAX_RECOVERY_PLAINTEXT_BYTES, RECOVERY_WORK_FACTOR, RecoveryHeader,
    preflight_recovery_header,
};

const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";
const APPLICATION_ID: &[u8] = b"LVLT";
const AGE_V1: &[u8] = b"age-encryption.org/v1\n";
const AGE_PREFIX: &[u8] = b"age-encryption.org/";
const SQLITE_PAGE_SIZE: u16 = 4096;
const MAX_VAULT_BYTES: u64 = 1 << 30;
const MAX_RECOVERY_BYTES: u64 = MAX_VAULT_BYTES + (1 << 20);

/// A public framing preflight check failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum FormatError {
    /// The prefix is shorter than the required public header.
    Truncated,
    /// The file does not identify the expected format.
    WrongFormat,
    /// The version is not supported by this reader.
    UnsupportedVersion,
    /// The reported size exceeds the format limit.
    TooLarge,
    /// The database header or row set does not describe an accepted snapshot.
    InvalidSnapshot,
    /// The encoding deviates from the deterministic v1 profile.
    Malformed,
    /// The object names an algorithm outside the v1 suite.
    UnsupportedAlgorithm,
    /// A parameter or identifier is outside the v1 bounds.
    InvalidParameters,
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "file header is truncated",
            Self::WrongFormat => "unrecognized file format",
            Self::UnsupportedVersion => "unsupported file format version",
            Self::TooLarge => "file exceeds the supported size limit",
            Self::InvalidSnapshot => "invalid vault snapshot structure",
            Self::Malformed => "malformed or non-canonical encoding",
            Self::UnsupportedAlgorithm => "unsupported algorithm suite",
            Self::InvalidParameters => "parameter outside the supported bounds",
        })
    }
}

impl std::error::Error for FormatError {}

/// Checks a closed, standalone v1 SQLite snapshot using its first 100 bytes.
///
/// Supply the length from the same stable file handle. This check does not read
/// the SQLite pages, inspect sidecars, or authenticate the vault.
///
/// # Errors
///
/// Returns a framing error if the header, version, or declared size differs
/// from the v1 snapshot profile.
pub fn preflight_snapshot(header: &[u8], file_len: u64) -> Result<(), FormatError> {
    let header = header.get(..100).ok_or(FormatError::Truncated)?;
    if file_len < 100 {
        return Err(FormatError::Truncated);
    }
    if file_len > MAX_VAULT_BYTES {
        return Err(FormatError::TooLarge);
    }
    if !header.starts_with(SQLITE_MAGIC) || &header[68..72] != APPLICATION_ID {
        return Err(FormatError::WrongFormat);
    }
    if header[60..64] != 1_u32.to_be_bytes() {
        return Err(FormatError::UnsupportedVersion);
    }

    let page_count = u32::from_be_bytes([header[28], header[29], header[30], header[31]]);
    if header[16..18] != SQLITE_PAGE_SIZE.to_be_bytes()
        || header[18..21] != [1, 1, 0]
        || header[21..24] != [64, 32, 32]
        || header[24..28] != header[92..96]
        || header[44..48] != 4_u32.to_be_bytes()
        || header[56..60] != 1_u32.to_be_bytes()
        || header[72..92].iter().any(|&byte| byte != 0)
        || page_count == 0
        || u64::from(page_count) * u64::from(SQLITE_PAGE_SIZE) != file_len
    {
        return Err(FormatError::InvalidSnapshot);
    }
    Ok(())
}

/// Checks the binary age v1 marker and overall recovery file size.
///
/// This does not decode recipient stanzas, open the package, or verify its
/// authentication tag. Supply the length from the same stable file handle.
///
/// # Errors
///
/// Returns a framing error if the public marker or size is unsupported.
pub fn preflight_recovery(prefix: &[u8], file_len: u64) -> Result<(), FormatError> {
    if file_len <= AGE_V1.len() as u64 || prefix.len() < AGE_V1.len() {
        return Err(FormatError::Truncated);
    }
    if file_len > MAX_RECOVERY_BYTES {
        return Err(FormatError::TooLarge);
    }
    if prefix.starts_with(AGE_V1) {
        return Ok(());
    }
    if prefix.starts_with(AGE_PREFIX) {
        return Err(FormatError::UnsupportedVersion);
    }
    Err(FormatError::WrongFormat)
}
