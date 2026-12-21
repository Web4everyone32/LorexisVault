//! Encryption and decryption of v1 recovery packages.

use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::iter;

use age::secrecy::SecretString;
use age::{DecryptError, Decryptor, Encryptor, scrypt};
use vault_format::{
    FormatError, MAX_RECOVERY_PLAINTEXT_BYTES, RECOVERY_WORK_FACTOR, preflight_recovery_header,
};

/// Smallest accepted recovery passphrase in bytes.
const MIN_PASSPHRASE_BYTES: usize = 1;
/// Largest accepted recovery passphrase in bytes.
const MAX_PASSPHRASE_BYTES: usize = 1024;
/// Copy buffer size, one age STREAM chunk.
const BUFFER_BYTES: usize = 64 * 1024;

/// The profile work factor, log2(N), parsed from the format constant.
const WORK_FACTOR: u8 = {
    let digits = RECOVERY_WORK_FACTOR;
    let mut value: u8 = 0;
    let mut index = 0;
    while index < digits.len() {
        assert!(digits[index].is_ascii_digit());
        value = value * 10 + (digits[index] - b'0');
        index += 1;
    }
    assert!(0 < value && value < 64);
    value
};

/// A recovery package operation failed.
///
/// Messages never contain passphrases, plaintext, or messages from the age
/// library.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RecoveryError {
    /// The recovery passphrase is not 1–1024 bytes of UTF-8.
    InvalidPassphrase,
    /// The public package layout is outside the v1 recovery profile.
    Format(FormatError),
    /// Authentication failed: a wrong passphrase, or an altered, truncated, or
    /// extended package.
    DecryptionFailed,
    /// The snapshot or decrypted payload exceeds the 1 GiB limit.
    TooLarge,
    /// Reading the input or writing the output failed.
    Io(ErrorKind),
    /// The age library refused to build the package.
    Age,
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPassphrase => {
                f.write_str("recovery passphrase must be 1 to 1024 bytes of UTF-8")
            }
            Self::Format(error) => write!(f, "unsupported recovery package: {error}"),
            Self::DecryptionFailed => f.write_str("recovery package authentication failed"),
            Self::TooLarge => f.write_str("recovery payload exceeds the supported size limit"),
            Self::Io(kind) => write!(f, "recovery package I/O failed: {kind}"),
            Self::Age => f.write_str("recovery package encryption failed"),
        }
    }
}

impl std::error::Error for RecoveryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Format(error) => Some(error),
            _ => None,
        }
    }
}

/// Validate the exact passphrase bytes without normalization.
fn passphrase(bytes: &[u8]) -> Result<SecretString, RecoveryError> {
    if !(MIN_PASSPHRASE_BYTES..=MAX_PASSPHRASE_BYTES).contains(&bytes.len()) {
        return Err(RecoveryError::InvalidPassphrase);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| RecoveryError::InvalidPassphrase)?;
    Ok(SecretString::from(text))
}

/// Read into `buf`, retrying interrupted reads.
fn read_retrying(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buf) {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// Encrypt a v1 SQLite snapshot as a v1 recovery package.
///
/// Writes binary age v1 with one scrypt recipient at work factor 18 and a
/// library-generated salt and file key. The passphrase is used as exact UTF-8
/// bytes without normalization. The snapshot is streamed and is not
/// validated here; the caller supplies a closed, validated snapshot. Returns
/// `output` after the final STREAM chunk is written.
///
/// # Errors
///
/// Returns [`RecoveryError::InvalidPassphrase`] for a passphrase outside the
/// profile, [`RecoveryError::TooLarge`] once the snapshot exceeds 1 GiB,
/// [`RecoveryError::Io`] for read or write failures, and [`RecoveryError::Age`]
/// if the library refuses the recipient. On any error the bytes already
/// written to `output` are an incomplete package and must be discarded.
pub fn encrypt_package<W: Write>(
    recovery_passphrase: &[u8],
    snapshot: &mut impl Read,
    output: W,
) -> Result<W, RecoveryError> {
    encrypt_bounded(
        recovery_passphrase,
        snapshot,
        output,
        MAX_RECOVERY_PLAINTEXT_BYTES,
    )
}

/// [`encrypt_package`] with an explicit snapshot size limit.
fn encrypt_bounded<W: Write>(
    recovery_passphrase: &[u8],
    snapshot: &mut impl Read,
    output: W,
    limit: u64,
) -> Result<W, RecoveryError> {
    let mut recipient = scrypt::Recipient::new(passphrase(recovery_passphrase)?);
    recipient.set_work_factor(WORK_FACTOR);
    let encryptor = Encryptor::with_recipients(iter::once(&recipient as &dyn age::Recipient))
        .map_err(|_| RecoveryError::Age)?;
    let mut writer = encryptor
        .wrap_output(output)
        .map_err(|error| RecoveryError::Io(error.kind()))?;

    let mut buf = vec![0; BUFFER_BYTES];
    let mut total: u64 = 0;
    loop {
        let read =
            read_retrying(snapshot, &mut buf).map_err(|error| RecoveryError::Io(error.kind()))?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > limit {
            return Err(RecoveryError::TooLarge);
        }
        writer
            .write_all(&buf[..read])
            .map_err(|error| RecoveryError::Io(error.kind()))?;
    }
    writer
        .finish()
        .map_err(|error| RecoveryError::Io(error.kind()))
}

/// Decrypt a v1 recovery package into `output`.
///
/// `package_prefix` holds at least the first 4096 bytes of the package, or the
/// whole package if shorter, and `package_len` is its length from the same
/// stable file handle. `package` must yield the complete package from byte 0.
/// The public header is checked with
/// [`preflight_recovery_header`] before any scrypt work. The bytes read from
/// `package` must match `package_prefix` and total exactly `package_len`.
/// Decryption reads through the authenticated final STREAM chunk and EOF.
/// Returns `output` and the plaintext length.
///
/// # Errors
///
/// Returns [`RecoveryError::InvalidPassphrase`] for a passphrase outside the
/// profile, [`RecoveryError::Format`] for a layout outside the profile or a
/// package that disagrees with its prefix or length,
/// [`RecoveryError::DecryptionFailed`] for any authentication failure,
/// [`RecoveryError::TooLarge`] past the plaintext limit, and
/// [`RecoveryError::Io`] for read or write failures.
///
/// On any error the bytes already written to `output` are unauthenticated and
/// the caller must discard them.
pub fn decrypt_package<W: Write>(
    recovery_passphrase: &[u8],
    package_prefix: &[u8],
    package_len: u64,
    package: impl Read,
    output: W,
) -> Result<(W, u64), RecoveryError> {
    decrypt_bounded(
        recovery_passphrase,
        package_prefix,
        package_len,
        package,
        output,
        MAX_RECOVERY_PLAINTEXT_BYTES,
    )
}

/// [`decrypt_package`] with an explicit plaintext size limit.
fn decrypt_bounded<W: Write>(
    recovery_passphrase: &[u8],
    package_prefix: &[u8],
    package_len: u64,
    package: impl Read,
    mut output: W,
    limit: u64,
) -> Result<(W, u64), RecoveryError> {
    let secret = passphrase(recovery_passphrase)?;
    let header =
        preflight_recovery_header(package_prefix, package_len).map_err(RecoveryError::Format)?;
    let limit = header.max_plaintext_len.min(limit);
    let mut input = BoundPackage {
        inner: package,
        prefix: &package_prefix[..header.header_len],
        len: package_len,
        pos: 0,
        fault: None,
        ended_early: false,
    };

    let decryptor = match Decryptor::new(&mut input) {
        Ok(decryptor) => decryptor,
        Err(error) => return Err(input.map_age(&error)),
    };
    if !decryptor.is_scrypt() {
        return Err(RecoveryError::Format(FormatError::UnsupportedAlgorithm));
    }
    // Construct the identity only after the public checks pass.
    let mut identity = scrypt::Identity::new(secret);
    identity.set_max_work_factor(WORK_FACTOR);
    let mut reader = match decryptor.decrypt(iter::once(&identity as &dyn age::Identity)) {
        Ok(reader) => reader,
        Err(error) => return Err(input.map_age(&error)),
    };

    let mut buf = vec![0; BUFFER_BYTES];
    let mut total: u64 = 0;
    let result = loop {
        let read = match read_retrying(&mut reader, &mut buf) {
            Ok(read) => read,
            Err(error) => break Err(error),
        };
        if read == 0 {
            break Ok(());
        }
        total += read as u64;
        if total > limit {
            return Err(RecoveryError::TooLarge);
        }
        output
            .write_all(&buf[..read])
            .map_err(|error| RecoveryError::Io(error.kind()))?;
    };
    drop(reader);
    if let Err(error) = result {
        return Err(input.map_stream(&error));
    }
    if let Some(fault) = input.fault {
        return Err(fault);
    }
    if input.pos != input.len {
        return Err(RecoveryError::Format(FormatError::Truncated));
    }
    output
        .flush()
        .map_err(|error| RecoveryError::Io(error.kind()))?;
    Ok((output, total))
}

/// Map a library error that did not come from the input reader.
fn age_error(error: &DecryptError) -> RecoveryError {
    match error {
        DecryptError::ExcessiveWork { .. } => RecoveryError::Format(FormatError::InvalidParameters),
        DecryptError::InvalidHeader => RecoveryError::Format(FormatError::Malformed),
        DecryptError::UnknownFormat => RecoveryError::Format(FormatError::UnsupportedVersion),
        DecryptError::Io(io) => stream_kind(io.kind()),
        _ => RecoveryError::DecryptionFailed,
    }
}

/// Classify a STREAM read error that did not come from the input reader.
fn stream_kind(kind: ErrorKind) -> RecoveryError {
    match kind {
        // Tag failures, trailing data, and an empty final chunk.
        ErrorKind::InvalidData
        // A stream that ends before its final chunk.
        | ErrorKind::UnexpectedEof => RecoveryError::DecryptionFailed,
        kind => RecoveryError::Io(kind),
    }
}

/// Reader that binds the decrypted bytes to the preflighted prefix and length.
struct BoundPackage<'a, R> {
    inner: R,
    /// The preflighted header bytes, through the MAC line.
    prefix: &'a [u8],
    /// The declared package length.
    len: u64,
    /// Bytes yielded so far.
    pos: u64,
    /// The first input fault, which takes precedence over library errors.
    fault: Option<RecoveryError>,
    /// The input reached EOF before the declared length.
    ended_early: bool,
}

impl<R> BoundPackage<'_, R> {
    fn fail(&mut self, fault: RecoveryError) -> io::Error {
        self.fault.get_or_insert(fault);
        io::Error::from(ErrorKind::InvalidData)
    }

    fn map_age(&self, error: &DecryptError) -> RecoveryError {
        self.fault
            .unwrap_or_else(|| self.short().unwrap_or(age_error(error)))
    }

    fn map_stream(&self, error: &io::Error) -> RecoveryError {
        self.fault
            .unwrap_or_else(|| self.short().unwrap_or(stream_kind(error.kind())))
    }

    /// A package that ended before its declared length.
    fn short(&self) -> Option<RecoveryError> {
        self.ended_early
            .then_some(RecoveryError::Format(FormatError::Truncated))
    }
}

impl<R: Read> Read for BoundPackage<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.fault.is_some() {
            return Err(io::Error::from(ErrorKind::InvalidData));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining = self.len - self.pos;
        if remaining == 0 {
            // Anything past the declared length is outside the package.
            let mut probe = [0; 1];
            return match read_retrying(&mut self.inner, &mut probe) {
                Ok(0) => Ok(0),
                Ok(_) => Err(self.fail(RecoveryError::Format(FormatError::Malformed))),
                Err(error) => Err(self.fail(RecoveryError::Io(error.kind()))),
            };
        }
        let want = buf
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let read = match self.inner.read(&mut buf[..want]) {
            Ok(read) => read,
            Err(error) if error.kind() == ErrorKind::Interrupted => return Err(error),
            Err(error) => return Err(self.fail(RecoveryError::Io(error.kind()))),
        };
        // Compare any bytes that overlap the preflighted header.
        let start = usize::try_from(self.pos).unwrap_or(usize::MAX);
        if start < self.prefix.len() {
            let end = self.prefix.len().min(start + read);
            if buf[..end - start] != self.prefix[start..end] {
                return Err(self.fail(RecoveryError::Format(FormatError::Malformed)));
            }
        }
        if read == 0 {
            self.ended_early = true;
        }
        self.pos += read as u64;
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_factor_matches_the_format_constant() {
        assert_eq!(WORK_FACTOR, 18);
        assert_eq!(WORK_FACTOR.to_string().as_bytes(), RECOVERY_WORK_FACTOR);
    }

    const FIXTURE: &[u8] =
        include_bytes!("../../vault-format/tests/fixtures/v1-recovery-synthetic.age");
    const PASSPHRASE: &[u8] = b"public synthetic recovery passphrase";

    #[test]
    fn enforces_the_plaintext_limit_while_streaming() {
        // The fixture holds 16384 plaintext bytes in one chunk.
        let result = decrypt_bounded(
            PASSPHRASE,
            FIXTURE,
            FIXTURE.len() as u64,
            FIXTURE,
            Vec::new(),
            16383,
        );
        assert_eq!(result.map(|(_, len)| len), Err(RecoveryError::TooLarge));
        let snapshot = vec![0; BUFFER_BYTES + 1];
        let result = encrypt_bounded(
            PASSPHRASE,
            &mut &snapshot[..],
            Vec::new(),
            BUFFER_BYTES as u64,
        );
        assert_eq!(result, Err(RecoveryError::TooLarge));
        let package = encrypt_bounded(
            PASSPHRASE,
            &mut &snapshot[..BUFFER_BYTES],
            Vec::new(),
            BUFFER_BYTES as u64,
        )
        .unwrap();
        assert_eq!(package.len(), header_and_payload(&package));
    }

    /// Length implied by the preflighted header for one full chunk.
    fn header_and_payload(package: &[u8]) -> usize {
        let header = preflight_recovery_header(package, package.len() as u64).unwrap();
        assert_eq!(header.max_plaintext_len, BUFFER_BYTES as u64);
        header.header_len + 16 + BUFFER_BYTES + 16
    }

    #[test]
    fn errors_display_without_data() {
        for error in [
            RecoveryError::InvalidPassphrase,
            RecoveryError::Format(FormatError::Malformed),
            RecoveryError::DecryptionFailed,
            RecoveryError::TooLarge,
            RecoveryError::Io(ErrorKind::PermissionDenied),
            RecoveryError::Age,
        ] {
            assert!(!error.to_string().is_empty());
        }
    }

    #[test]
    fn bound_reader_rejects_prefix_mismatch_and_overlong_input() {
        let mut bound = BoundPackage {
            inner: &b"abcdef"[..],
            prefix: b"abX",
            len: 6,
            pos: 0,
            fault: None,
            ended_early: false,
        };
        let mut buf = [0; 8];
        assert!(bound.read(&mut buf).is_err());
        assert_eq!(
            bound.fault,
            Some(RecoveryError::Format(FormatError::Malformed))
        );

        let mut bound = BoundPackage {
            inner: &b"abcdefg"[..],
            prefix: b"abc",
            len: 6,
            pos: 0,
            fault: None,
            ended_early: false,
        };
        assert_eq!(bound.read(&mut buf).unwrap(), 6);
        assert!(bound.read(&mut buf).is_err());
        assert_eq!(
            bound.fault,
            Some(RecoveryError::Format(FormatError::Malformed))
        );
    }
}
