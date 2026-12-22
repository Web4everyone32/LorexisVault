//! v1 recovery package tests with public synthetic data only.
//!
//! Each scrypt derivation at work factor 18 allocates 256 MiB, so tests that
//! derive keys hold one lock and run one at a time.

use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use vault_format::{FormatError, MAX_RECOVERY_HEADER_BYTES, preflight_recovery_header};
use vault_recovery::{RecoveryError, decrypt_package, encrypt_package};

/// Written from the age specification by `age_fixture.py`.
const FIXTURE: &[u8] =
    include_bytes!("../../vault-format/tests/fixtures/v1-recovery-synthetic.age");
const SNAPSHOT: &[u8] = include_bytes!("../../vault-format/tests/fixtures/v1-structural.sqlite");
const FIXTURE_PASSPHRASE: &[u8] = b"public synthetic recovery passphrase";
/// Passphrase of the Rust-written package checked by the Python verifier.
const RUST_PASSPHRASE: &str = "public synthetic rust recovery passphrase";
const FIXTURE_STANZA: &[u8] = b"-> scrypt sLGys7S1tre4ubq7vL2+vw 18\n";
const CHUNK: usize = 64 * 1024;
const PROMPT: Duration = Duration::from_secs(1);

static SCRYPT: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SCRYPT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn prefix(package: &[u8]) -> &[u8] {
    &package[..package.len().min(MAX_RECOVERY_HEADER_BYTES)]
}

fn decrypt(passphrase: &[u8], package: &[u8]) -> Result<Vec<u8>, RecoveryError> {
    decrypt_package(
        passphrase,
        prefix(package),
        package.len() as u64,
        package,
        Vec::new(),
    )
    .map(|(plaintext, len)| {
        assert_eq!(len, plaintext.len() as u64);
        plaintext
    })
}

fn encrypt(passphrase: &[u8], plaintext: &[u8]) -> Vec<u8> {
    encrypt_package(passphrase, &mut &plaintext[..], Vec::new()).unwrap()
}

/// Deterministic public bytes that are not a repeating 64 KiB pattern.
fn synthetic(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(31) ^ (i >> 9)) as u8)
        .collect()
}

fn header_len(package: &[u8]) -> usize {
    preflight_recovery_header(prefix(package), package.len() as u64)
        .unwrap()
        .header_len
}

fn replace(package: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let at = package
        .windows(from.len())
        .position(|window| window == from)
        .unwrap();
    [&package[..at], to, &package[at + from.len()..]].concat()
}

/// Swap the case of the first letter at or after `from`, keeping base64 valid.
fn swap_case(package: &[u8], from: usize) -> Vec<u8> {
    let at = from
        + package[from..]
            .iter()
            .position(u8::is_ascii_alphabetic)
            .unwrap();
    let mut altered = package.to_vec();
    altered[at] ^= 0x20;
    altered
}

fn flip(package: &[u8], index: usize) -> Vec<u8> {
    let mut altered = package.to_vec();
    altered[index] ^= 1;
    altered
}

/// A Rust-written package whose last chunk holds one byte.
fn two_chunk_package() -> &'static (Vec<u8>, Vec<u8>) {
    static PACKAGE: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    PACKAGE.get_or_init(|| {
        let plaintext = synthetic(CHUNK + 1);
        let package = encrypt(FIXTURE_PASSPHRASE, &plaintext);
        (plaintext, package)
    })
}

#[test]
fn decrypts_the_independent_python_package() {
    let _guard = serial();
    let start = Instant::now();
    assert_eq!(decrypt(FIXTURE_PASSPHRASE, FIXTURE).unwrap(), SNAPSHOT);
    eprintln!("fixture decryption took {:?}", start.elapsed());
}

#[test]
fn round_trips_across_chunk_boundaries() {
    let _guard = serial();
    for len in [0, CHUNK, CHUNK + 1, 200 * 1024 + 123] {
        let plaintext = synthetic(len);
        let package = encrypt(FIXTURE_PASSPHRASE, &plaintext);
        let header = preflight_recovery_header(prefix(&package), package.len() as u64).unwrap();
        assert_eq!(header.max_plaintext_len, len as u64);
        let text = &package[..header.header_len];
        assert!(text.starts_with(b"age-encryption.org/v1\n-> scrypt "));
        assert!(text.windows(4).any(|window| window == b" 18\n"));
        assert_eq!(decrypt(FIXTURE_PASSPHRASE, &package).unwrap(), plaintext);
    }
}

#[test]
fn uses_fresh_salt_and_keys_for_each_package() {
    let _guard = serial();
    let first = encrypt(FIXTURE_PASSPHRASE, b"synthetic");
    let second = encrypt(FIXTURE_PASSPHRASE, b"synthetic");
    assert_ne!(first[..header_len(&first)], second[..header_len(&second)]);
    assert_ne!(first, second);
}

#[test]
fn writes_a_rust_package_for_independent_verification() {
    let _guard = serial();
    let plaintext = synthetic(200 * 1024 + 123);
    let package = encrypt(RUST_PASSPHRASE.as_bytes(), &plaintext);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("rust-recovery.age"), &package).unwrap();
    std::fs::write(dir.join("rust-recovery.bin"), &plaintext).unwrap();
    assert_eq!(
        decrypt(RUST_PASSPHRASE.as_bytes(), &package).unwrap(),
        plaintext
    );
}

#[test]
fn rejects_wrong_passphrases_and_altered_packages() {
    let _guard = serial();
    let mac_at = FIXTURE.windows(4).position(|w| w == b"--- ").unwrap() + 5;
    // Change a salt character to another valid one inside the stanza.
    let salt_at = FIXTURE
        .windows(FIXTURE_STANZA.len())
        .position(|window| window == FIXTURE_STANZA)
        .unwrap()
        + b"-> scrypt ".len()
        + 2;
    let cases: [(&str, &[u8], Vec<u8>); 8] = [
        (
            "wrong passphrase",
            b"wrong synthetic passphrase",
            FIXTURE.to_vec(),
        ),
        (
            "header salt",
            FIXTURE_PASSPHRASE,
            swap_case(FIXTURE, salt_at),
        ),
        ("header MAC", FIXTURE_PASSPHRASE, swap_case(FIXTURE, mac_at)),
        (
            "payload nonce",
            FIXTURE_PASSPHRASE,
            flip(FIXTURE, header_len(FIXTURE)),
        ),
        (
            "payload",
            FIXTURE_PASSPHRASE,
            flip(FIXTURE, FIXTURE.len() - 5),
        ),
        (
            "truncated by 1",
            FIXTURE_PASSPHRASE,
            FIXTURE[..FIXTURE.len() - 1].to_vec(),
        ),
        (
            "truncated by 17",
            FIXTURE_PASSPHRASE,
            FIXTURE[..FIXTURE.len() - 17].to_vec(),
        ),
        (
            "appended byte",
            FIXTURE_PASSPHRASE,
            [FIXTURE, &[0]].concat(),
        ),
    ];
    for (name, passphrase, package) in cases {
        assert_eq!(
            decrypt(passphrase, &package),
            Err(RecoveryError::DecryptionFailed),
            "{name}"
        );
    }
}

#[test]
fn rejects_a_stream_truncated_at_a_chunk_boundary() {
    let _guard = serial();
    let (plaintext, package) = two_chunk_package();
    assert_eq!(&decrypt(FIXTURE_PASSPHRASE, package).unwrap(), plaintext);
    // Drop the final one-byte chunk and its tag so the stream ends on a full
    // chunk that was not sealed as the last one.
    let truncated = &package[..package.len() - 17];
    let header = preflight_recovery_header(prefix(truncated), truncated.len() as u64).unwrap();
    assert_eq!(header.max_plaintext_len, CHUNK as u64);
    assert_eq!(
        decrypt(FIXTURE_PASSPHRASE, truncated),
        Err(RecoveryError::DecryptionFailed)
    );
    // Swapping in a full chunk sealed as non-final cannot pass either.
    let extended = [&package[..], &package[package.len() - 17..]].concat();
    assert_eq!(
        decrypt(FIXTURE_PASSPHRASE, &extended),
        Err(RecoveryError::DecryptionFailed)
    );
}

#[test]
fn rejects_unsupported_headers_before_derivation() {
    let body_and_stanza = {
        let start = FIXTURE
            .windows(FIXTURE_STANZA.len())
            .position(|window| window == FIXTURE_STANZA)
            .unwrap();
        let body_end = start
            + FIXTURE_STANZA.len()
            + FIXTURE[start + FIXTURE_STANZA.len()..]
                .iter()
                .position(|&byte| byte == b'\n')
                .unwrap()
            + 1;
        FIXTURE[start..body_end].to_vec()
    };
    let cases = [
        (
            replace(FIXTURE, b" 18\n", b" 19\n"),
            FormatError::InvalidParameters,
        ),
        (
            replace(FIXTURE, b" 18\n", b" 22\n"),
            FormatError::InvalidParameters,
        ),
        (
            replace(FIXTURE, b"--- ", &[&body_and_stanza[..], b"--- "].concat()),
            FormatError::Malformed,
        ),
        (
            replace(FIXTURE, b"-> scrypt ", b"-> X25519 "),
            FormatError::UnsupportedAlgorithm,
        ),
    ];
    for (package, expected) in cases {
        let start = Instant::now();
        assert_eq!(
            decrypt(FIXTURE_PASSPHRASE, &package),
            Err(RecoveryError::Format(expected))
        );
        assert!(start.elapsed() < PROMPT, "{:?}", start.elapsed());
    }
}

#[test]
fn binds_the_stream_to_the_preflighted_prefix_and_length() {
    // A stream that differs from the checked prefix fails before derivation.
    let altered = replace(FIXTURE, b" 18\n", b" 19\n");
    let start = Instant::now();
    assert_eq!(
        decrypt_package(
            FIXTURE_PASSPHRASE,
            prefix(FIXTURE),
            FIXTURE.len() as u64,
            &altered[..],
            Vec::new(),
        )
        .map(|(_, len)| len),
        Err(RecoveryError::Format(FormatError::Malformed))
    );
    assert!(start.elapsed() < PROMPT);

    let _guard = serial();
    // A stream shorter than the declared length.
    assert_eq!(
        decrypt_package(
            FIXTURE_PASSPHRASE,
            prefix(FIXTURE),
            FIXTURE.len() as u64 + 16,
            FIXTURE,
            Vec::new(),
        )
        .map(|(_, len)| len),
        Err(RecoveryError::Format(FormatError::Truncated))
    );
    // A stream longer than the declared length.
    let longer = [FIXTURE, b"x"].concat();
    assert_eq!(
        decrypt_package(
            FIXTURE_PASSPHRASE,
            prefix(FIXTURE),
            FIXTURE.len() as u64,
            &longer[..],
            Vec::new(),
        )
        .map(|(_, len)| len),
        Err(RecoveryError::Format(FormatError::Malformed))
    );
}

#[test]
fn validates_passphrases_without_normalization() {
    let long = vec![b'a'; 1025];
    for passphrase in [&b""[..], &long, &[0xff, 0xfe, b'a'], &[b'a', 0xc3]] {
        assert_eq!(
            encrypt_package(passphrase, &mut &b"synthetic"[..], Vec::new()),
            Err(RecoveryError::InvalidPassphrase)
        );
        let start = Instant::now();
        assert_eq!(
            decrypt(passphrase, FIXTURE),
            Err(RecoveryError::InvalidPassphrase)
        );
        assert!(start.elapsed() < PROMPT);
    }

    let _guard = serial();
    // The 1024-byte maximum is accepted.
    let longest = "\u{e9}".repeat(512);
    let package = encrypt(longest.as_bytes(), b"synthetic");
    assert_eq!(decrypt(longest.as_bytes(), &package).unwrap(), b"synthetic");
    // Canonically equivalent forms are different passphrases.
    let decomposed = encrypt("e\u{301}".as_bytes(), b"synthetic");
    assert_eq!(
        decrypt("\u{e9}".as_bytes(), &decomposed),
        Err(RecoveryError::DecryptionFailed)
    );
}

struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::from(ErrorKind::PermissionDenied))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FailingReader;

impl Read for FailingReader {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(ErrorKind::BrokenPipe))
    }
}

#[test]
fn reports_input_and_output_failures() {
    let _guard = serial();
    assert!(matches!(
        decrypt_package(
            FIXTURE_PASSPHRASE,
            prefix(FIXTURE),
            FIXTURE.len() as u64,
            FIXTURE,
            FailingWriter,
        ),
        Err(RecoveryError::Io(ErrorKind::PermissionDenied))
    ));
    assert!(matches!(
        decrypt_package(
            FIXTURE_PASSPHRASE,
            prefix(FIXTURE),
            FIXTURE.len() as u64,
            FailingReader,
            Vec::new(),
        ),
        Err(RecoveryError::Io(ErrorKind::BrokenPipe))
    ));
    assert!(matches!(
        encrypt_package(FIXTURE_PASSPHRASE, &mut FailingReader, Vec::new()),
        Err(RecoveryError::Io(ErrorKind::BrokenPipe))
    ));
}

/// Yields zero bytes without end.
struct Endless;

impl Read for Endless {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        buf.fill(0);
        Ok(buf.len())
    }
}

/// Discards output while counting it.
struct Sink(u64);

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Streams 1 GiB through age, which takes minutes without optimization. Run it
/// with `cargo test -p vault-recovery --release -- --ignored`.
#[test]
#[ignore = "encrypts 1 GiB; run in release with --ignored"]
fn refuses_snapshots_over_one_gibibyte() {
    let _guard = serial();
    let mut input = Endless.take((1 << 30) + 1);
    assert!(matches!(
        encrypt_package(FIXTURE_PASSPHRASE, &mut input, Sink(0)),
        Err(RecoveryError::TooLarge)
    ));
}
