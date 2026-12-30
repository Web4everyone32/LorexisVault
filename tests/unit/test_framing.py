"""Preflight checks of vault and recovery file headers."""

import pytest

from lorexisvault.vault_format import (
    MAX_RECOVERY_HEADER_BYTES,
    FormatErrorKind,
    RecoveryHeader,
    preflight_recovery,
    preflight_recovery_header,
    preflight_snapshot,
)
from tests.helpers import FIXTURES, fails

SNAPSHOT = (FIXTURES / "v1-structural.sqlite").read_bytes()
MARKER = b"age-encryption.org/v1\n"
PACKAGE = (FIXTURES / "v1-recovery-synthetic.age").read_bytes()
STANZA = b"-> scrypt sLGys7S1tre4ubq7vL2+vw 18\n"
BODY = b"XLVg6zGyKBZmkTNtk1CB5UC63PgZpBgfloBiJwd8Y7o\n"
MAC = b"--- 4ZTw9X0lJh3owFQHkIO6ZVQYGwvGuibWqeKK4hCp1TE\n"
HEADER_END = PACKAGE.index(b"\n", PACKAGE.index(b"--- ")) + 1


def patched(offset: int, value: bytes) -> bytes:
    header = bytearray(SNAPSHOT[:100])
    header[offset : offset + len(value)] = value
    return bytes(header)


def with_header(*lines: bytes) -> bytes:
    """Replace the header after its version line and keep the payload."""
    return MARKER + b"".join(lines) + PACKAGE[HEADER_END:]


def check(package: bytes) -> RecoveryHeader:
    return preflight_recovery_header(package, len(package))


def test_recognizes_the_sqlite_generated_v1_header() -> None:
    preflight_snapshot(SNAPSHOT[:100], len(SNAPSHOT))


@pytest.mark.parametrize(
    ("header", "length", "kind"),
    [
        (SNAPSHOT[:99], 99, FormatErrorKind.TRUNCATED),
        (SNAPSHOT, 99, FormatErrorKind.TRUNCATED),
        (SNAPSHOT, len(SNAPSHOT) - 1, FormatErrorKind.INVALID_SNAPSHOT),
        (SNAPSHOT, len(SNAPSHOT) + 4096, FormatErrorKind.INVALID_SNAPSHOT),
        (SNAPSHOT, (1 << 30) + 1, FormatErrorKind.TOO_LARGE),
        (patched(68, bytes(4)), len(SNAPSHOT), FormatErrorKind.WRONG_FORMAT),
        (patched(60, bytes([0, 0, 0, 2])), len(SNAPSHOT), FormatErrorKind.UNSUPPORTED_VERSION),
        (patched(18, b"\x02\x02"), len(SNAPSHOT), FormatErrorKind.INVALID_SNAPSHOT),
        (patched(92, bytes([SNAPSHOT[92] ^ 1])), len(SNAPSHOT), FormatErrorKind.INVALID_SNAPSHOT),
        *(
            (
                patched(at, bytes([SNAPSHOT[at] ^ 1])),
                len(SNAPSHOT),
                FormatErrorKind.INVALID_SNAPSHOT,
            )
            for at in (16, 20, 21, 47, 59, 72)
        ),
    ],
)
def test_rejects_other_headers(header: bytes, length: int, kind: FormatErrorKind) -> None:
    with fails(kind):
        preflight_snapshot(header, length)


def test_recognizes_only_the_binary_age_v1_marker() -> None:
    # Git may check the text fixture out with other line endings.
    marker = (FIXTURES / "age-v1-marker.txt").read_bytes().replace(b"\r\n", b"\n")
    assert marker == MARKER
    preflight_recovery(marker, 200)
    for prefix, length, kind in [
        (marker, len(marker), FormatErrorKind.TRUNCATED),
        (b"age-encryption.org/v2\n", 200, FormatErrorKind.UNSUPPORTED_VERSION),
        (b"-----BEGIN AGE ENCRYPTED FILE-----", 200, FormatErrorKind.WRONG_FORMAT),
        (marker, (1 << 30) + (1 << 20) + 1, FormatErrorKind.TOO_LARGE),
    ]:
        with fails(kind):
            preflight_recovery(prefix, length)


def test_accepts_the_independent_package_and_bounds_its_plaintext() -> None:
    header = check(PACKAGE)
    # One 64 KiB chunk holds the 16 KiB snapshot exactly.
    assert header == RecoveryHeader(HEADER_END, len(SNAPSHOT))
    assert with_header(STANZA, BODY, MAC) == PACKAGE
    # A 4096-byte window is enough and later bytes are not needed.
    window = PACKAGE[:MAX_RECOVERY_HEADER_BYTES]
    assert preflight_recovery_header(window, len(PACKAGE)) == header


def test_rejects_other_recipients_and_work_factors() -> None:
    x25519 = b"-> X25519 sLGys7S1tre4ubq7vL2+vwsLGys7S1tre4ubq7vL2+vw\n"
    with fails(FormatErrorKind.UNSUPPORTED_ALGORITHM):
        check(with_header(x25519, BODY, MAC))
    for work in (b"17", b"19", b"22", b"40", b"018"):
        with fails(FormatErrorKind.INVALID_PARAMETERS):
            check(with_header(b"-> scrypt sLGys7S1tre4ubq7vL2+vw " + work + b"\n", BODY, MAC))


@pytest.mark.parametrize(
    "lines",
    [
        (b"-> scrypt sLGys7S1tre4ubq7vL2+vw -1\n", BODY, MAC),
        ("-> scrypt sLGys7S1tre4ubq7vL2+vw ١٨\n".encode(), BODY, MAC),
        (b"-> scrypt sLGys7S1tre4ubq7vL2+vw\n", BODY, MAC),
        (b"-> scrypt sLGys7S1tre4ubq7vL2+vw 18 extra\n", BODY, MAC),
        (b"-> scrypt sLGys7S1tre4ubq7vL2+vw==  18\n", BODY, MAC),
        (b"-> scrypt sLGys7S1tre4ubq7vL2+vx 18\n", BODY, MAC),
        (b"->  scrypt sLGys7S1tre4ubq7vL2+vw 18\n", BODY, MAC),
        (STANZA, BODY, STANZA, BODY, MAC),
        (STANZA, b"\n", MAC),
        (STANZA, BODY[:-1] + b"A\n", MAC),
        (STANZA, BODY, BODY, MAC),
        (STANZA, BODY, MAC[:-2] + b"\n"),
        (STANZA, BODY, MAC.replace(b"--- ", b"---")),
        (STANZA, BODY, MAC[:-1] + b"\r\n"),
        # No MAC line within the 4096-byte window.
        (STANZA, b"A" * MAX_RECOVERY_HEADER_BYTES + b"\n", MAC),
    ],
)
def test_rejects_malformed_headers(lines: tuple[bytes, ...]) -> None:
    with fails(FormatErrorKind.MALFORMED):
        check(with_header(*lines))


def test_rejects_short_or_oversized_payloads() -> None:
    for keep in (0, 16, 31):
        with fails(FormatErrorKind.TRUNCATED):
            check(PACKAGE[: HEADER_END + keep])
    # At the file limit, the implied plaintext exceeds 1 GiB.
    for length in ((1 << 30) + (1 << 20) + 1, (1 << 30) + (1 << 20)):
        with fails(FormatErrorKind.TOO_LARGE):
            preflight_recovery_header(PACKAGE, length)


def test_rejects_armor_and_other_versions_before_parsing_stanzas() -> None:
    with fails(FormatErrorKind.WRONG_FORMAT):
        check(b"-----BEGIN AGE ENCRYPTED FILE-----\n")
    with fails(FormatErrorKind.UNSUPPORTED_VERSION):
        check(PACKAGE[:20] + b"2" + PACKAGE[21:])
