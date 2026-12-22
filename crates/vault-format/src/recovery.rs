//! Strict preflight of the v1 recovery package header.
//!
//! The v1 profile is binary age v1 with exactly one scrypt stanza at work
//! factor 18. This check runs on public bytes before any scrypt derivation or
//! decryption and rejects every other layout. It does not verify the header
//! MAC or the payload; a maintained age implementation must do that.

use crate::{AGE_V1, FormatError, MAX_RECOVERY_BYTES};

/// Largest accepted header, through the MAC line and its newline.
pub const MAX_RECOVERY_HEADER_BYTES: usize = 4096;
/// Largest accepted decrypted payload.
pub const MAX_RECOVERY_PLAINTEXT_BYTES: u64 = 1 << 30;
/// The only accepted scrypt work factor, log2(N).
pub const RECOVERY_WORK_FACTOR: &[u8] = b"18";

const STANZA_PREFIX: &[u8] = b"-> ";
const MAC_PREFIX: &[u8] = b"--- ";
const PAYLOAD_NONCE_BYTES: u64 = 16;
const CHUNK_BYTES: u64 = 64 * 1024;
const TAG_BYTES: u64 = 16;

/// Public layout of an accepted recovery package header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryHeader {
    /// Header length through the newline after the MAC.
    pub header_len: usize,
    /// Upper bound on the decrypted payload implied by the file length.
    pub max_plaintext_len: u64,
}

/// Check the exact v1 recovery header and the size implied by `file_len`.
///
/// Supply at least the first 4096 bytes, or the whole file if shorter, and the
/// length from the same stable file handle.
///
/// # Errors
///
/// Returns [`FormatError::UnsupportedAlgorithm`] for a recipient type other
/// than scrypt, [`FormatError::InvalidParameters`] for another work factor,
/// [`FormatError::TooLarge`] past the size limits, and
/// [`FormatError::Malformed`] for any other header deviation.
pub fn preflight_recovery_header(
    prefix: &[u8],
    file_len: u64,
) -> Result<RecoveryHeader, FormatError> {
    crate::preflight_recovery(prefix, file_len)?;
    let window = &prefix[..prefix.len().min(MAX_RECOVERY_HEADER_BYTES)];
    let mut lines = Lines {
        input: window,
        offset: 0,
    };

    if lines.next()? != &AGE_V1[..AGE_V1.len() - 1] {
        return Err(FormatError::UnsupportedVersion);
    }
    let stanza = lines.next()?;
    let arguments = stanza
        .strip_prefix(STANZA_PREFIX)
        .ok_or(FormatError::Malformed)?;
    let mut fields = arguments.split(|&byte| byte == b' ');
    let kind = fields
        .next()
        .filter(|kind| !kind.is_empty())
        .ok_or(FormatError::Malformed)?;
    if kind != b"scrypt" {
        return Err(FormatError::UnsupportedAlgorithm);
    }
    let salt = fields.next().ok_or(FormatError::Malformed)?;
    let work_factor = fields.next().ok_or(FormatError::Malformed)?;
    if fields.next().is_some() {
        return Err(FormatError::Malformed);
    }
    check_base64(salt, 16)?;
    if work_factor.is_empty() || !work_factor.iter().all(u8::is_ascii_digit) {
        return Err(FormatError::Malformed);
    }
    if work_factor != RECOVERY_WORK_FACTOR {
        return Err(FormatError::InvalidParameters);
    }
    // A 32-byte wrapped file key fits on one body line of 43 characters.
    check_base64(lines.next()?, 32)?;
    let mac_line = lines.next()?;
    // A second stanza or any other line here is outside the profile.
    let mac = mac_line
        .strip_prefix(MAC_PREFIX)
        .ok_or(FormatError::Malformed)?;
    check_base64(mac, 32)?;

    let header_len = lines.offset;
    let payload = file_len
        .checked_sub(header_len as u64)
        .ok_or(FormatError::Truncated)?;
    if payload < PAYLOAD_NONCE_BYTES + TAG_BYTES {
        return Err(FormatError::Truncated);
    }
    let sealed = payload - PAYLOAD_NONCE_BYTES;
    let chunks = sealed.div_ceil(CHUNK_BYTES + TAG_BYTES);
    let max_plaintext_len = sealed - chunks * TAG_BYTES;
    if max_plaintext_len > MAX_RECOVERY_PLAINTEXT_BYTES {
        return Err(FormatError::TooLarge);
    }
    Ok(RecoveryHeader {
        header_len,
        max_plaintext_len,
    })
}

struct Lines<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Lines<'a> {
    /// Return the next newline-terminated line without its newline.
    fn next(&mut self) -> Result<&'a [u8], FormatError> {
        let rest = &self.input[self.offset..];
        let end = rest
            .iter()
            .position(|&byte| byte == b'\n')
            .ok_or(FormatError::Malformed)?;
        self.offset += end + 1;
        Ok(&rest[..end])
    }
}

/// Require canonical unpadded standard base64 encoding exactly `len` bytes.
fn check_base64(text: &[u8], len: usize) -> Result<(), FormatError> {
    if text.len() != (len * 4).div_ceil(3) {
        return Err(FormatError::Malformed);
    }
    let mut last = 0;
    for &byte in text {
        last = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(FormatError::Malformed),
        };
    }
    // Unused low bits of the final character must be zero.
    let unused_bits = match len % 3 {
        1 => 4,
        2 => 2,
        _ => 0,
    };
    if last & ((1 << unused_bits) - 1) != 0 {
        return Err(FormatError::Malformed);
    }
    Ok(())
}

const _: () = assert!(MAX_RECOVERY_BYTES > MAX_RECOVERY_PLAINTEXT_BYTES);
