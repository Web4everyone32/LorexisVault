//! Recovery header preflight against the independently generated age package.

use vault_format::{FormatError, MAX_RECOVERY_HEADER_BYTES, preflight_recovery_header};

const PACKAGE: &[u8] = include_bytes!("fixtures/v1-recovery-synthetic.age");
const SNAPSHOT: &[u8] = include_bytes!("fixtures/v1-structural.sqlite");

fn header_end() -> usize {
    let mac = PACKAGE.windows(4).position(|w| w == b"--- ").unwrap();
    mac + PACKAGE[mac..].iter().position(|&b| b == b'\n').unwrap() + 1
}

/// Replace the header with `header` and keep the original payload.
fn with_header(header: &[u8]) -> Vec<u8> {
    let mut out = header.to_vec();
    out.extend_from_slice(&PACKAGE[header_end()..]);
    out
}

fn check(package: &[u8]) -> Result<vault_format::RecoveryHeader, FormatError> {
    preflight_recovery_header(package, package.len() as u64)
}

const LINE1: &str = "age-encryption.org/v1\n";
const BODY: &str = "XLVg6zGyKBZmkTNtk1CB5UC63PgZpBgfloBiJwd8Y7o\n";
const MAC: &str = "--- 4ZTw9X0lJh3owFQHkIO6ZVQYGwvGuibWqeKK4hCp1TE\n";

fn header(stanza: &str, body: &str, mac: &str) -> Vec<u8> {
    format!("{LINE1}{stanza}{body}{mac}").into_bytes()
}

#[test]
fn accepts_the_independent_fixture_and_bounds_its_plaintext() {
    let header = check(PACKAGE).unwrap();
    assert_eq!(header.header_len, header_end());
    // One 64 KiB chunk holds the 16 KiB snapshot exactly.
    assert_eq!(header.max_plaintext_len, SNAPSHOT.len() as u64);
    assert_eq!(
        with_header(&self::header(
            "-> scrypt sLGys7S1tre4ubq7vL2+vw 18\n",
            BODY,
            MAC
        )),
        PACKAGE
    );
    // A 4096-byte window is enough and later bytes are not needed.
    assert_eq!(
        preflight_recovery_header(&PACKAGE[..MAX_RECOVERY_HEADER_BYTES], PACKAGE.len() as u64),
        Ok(header)
    );
}

#[test]
fn rejects_other_recipients_and_work_factors() {
    let x25519 = "-> X25519 sLGys7S1tre4ubq7vL2+vwsLGys7S1tre4ubq7vL2+vw\n";
    assert_eq!(
        check(&with_header(&header(x25519, BODY, MAC))),
        Err(FormatError::UnsupportedAlgorithm)
    );
    for work in ["17", "19", "22", "40"] {
        let stanza = format!("-> scrypt sLGys7S1tre4ubq7vL2+vw {work}\n");
        assert_eq!(
            check(&with_header(&header(&stanza, BODY, MAC))),
            Err(FormatError::InvalidParameters),
            "work factor {work}"
        );
    }
    for stanza in [
        "-> scrypt sLGys7S1tre4ubq7vL2+vw 018\n",
        "-> scrypt sLGys7S1tre4ubq7vL2+vw -1\n",
        "-> scrypt sLGys7S1tre4ubq7vL2+vw\n",
        "-> scrypt sLGys7S1tre4ubq7vL2+vw 18 extra\n",
        "-> scrypt sLGys7S1tre4ubq7vL2+vw==  18\n",
        "-> scrypt sLGys7S1tre4ubq7vL2+vx 18\n",
        "->  scrypt sLGys7S1tre4ubq7vL2+vw 18\n",
    ] {
        let result = check(&with_header(&header(stanza, BODY, MAC)));
        assert!(
            matches!(
                result,
                Err(FormatError::Malformed | FormatError::InvalidParameters)
            ),
            "{stanza:?} gave {result:?}"
        );
    }
}

#[test]
fn rejects_extra_stanzas_bodies_and_malformed_mac_lines() {
    let scrypt = "-> scrypt sLGys7S1tre4ubq7vL2+vw 18\n";
    let cases = [
        (
            "second stanza",
            format!("{LINE1}{scrypt}{BODY}{scrypt}{BODY}{MAC}"),
        ),
        ("empty body", format!("{LINE1}{scrypt}\n{MAC}")),
        (
            "long body",
            format!("{LINE1}{scrypt}XLVg6zGyKBZmkTNtk1CB5UC63PgZpBgfloBiJwd8Y7oA\n{MAC}"),
        ),
        (
            "two body lines",
            format!("{LINE1}{scrypt}{BODY}{BODY}{MAC}"),
        ),
        (
            "short mac",
            format!("{LINE1}{scrypt}{BODY}--- 4ZTw9X0lJh3owFQHkIO6ZVQYGwvGuibWqeKK4hCp1T\n"),
        ),
        (
            "mac without space",
            format!("{LINE1}{scrypt}{BODY}---4ZTw9X0lJh3owFQHkIO6ZVQYGwvGuibWqeKK4hCp1TE\n"),
        ),
        (
            "carriage return",
            format!("{LINE1}{scrypt}{BODY}--- 4ZTw9X0lJh3owFQHkIO6ZVQYGwvGuibWqeKK4hCp1TE\r\n"),
        ),
    ];
    for (name, header) in cases {
        assert_eq!(
            check(&with_header(header.as_bytes())),
            Err(FormatError::Malformed),
            "{name}"
        );
    }
}

#[test]
fn rejects_oversized_headers_and_short_or_oversized_payloads() {
    // No MAC line within the 4096-byte window.
    let mut long = header("-> scrypt sLGys7S1tre4ubq7vL2+vw 18\n", "", "");
    long.resize(MAX_RECOVERY_HEADER_BYTES + 10, b'A');
    long.extend_from_slice(b"\n");
    long.extend_from_slice(MAC.as_bytes());
    long.extend_from_slice(&[0; 64]);
    assert_eq!(check(&long), Err(FormatError::Malformed));

    let end = header_end();
    for keep in [0, 16, 31] {
        let package = &PACKAGE[..end + keep];
        assert_eq!(
            check(package),
            Err(FormatError::Truncated),
            "payload {keep}"
        );
    }
    assert_eq!(
        preflight_recovery_header(PACKAGE, (1 << 30) + (1 << 20) + 1),
        Err(FormatError::TooLarge)
    );
    // At the file limit, the implied plaintext exceeds 1 GiB.
    assert_eq!(
        preflight_recovery_header(PACKAGE, (1 << 30) + (1 << 20)),
        Err(FormatError::TooLarge)
    );
}

#[test]
fn rejects_armor_and_other_versions_before_parsing_stanzas() {
    assert_eq!(
        check(b"-----BEGIN AGE ENCRYPTED FILE-----\n"),
        Err(FormatError::WrongFormat)
    );
    let mut v2 = PACKAGE.to_vec();
    v2[20] = b'2';
    assert_eq!(check(&v2), Err(FormatError::UnsupportedVersion));
}
