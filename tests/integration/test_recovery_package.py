"""The v1 recovery package: format, authentication, and bounds."""

import errno
import io
from dataclasses import dataclass
from functools import cache
from pathlib import Path

import pytest

from lorexisvault.recovery import (
    RecoveryError,
    RecoveryErrorKind,
    decrypt_package,
    encrypt_package,
    package,
)
from lorexisvault.utilities.errors import IoKind
from lorexisvault.vault_format import FormatError, FormatErrorKind, preflight_recovery_header
from tests.compatibility import write_package
from tests.compatibility.independent import age_fixture
from tests.compatibility.independent.age_binary_interop import WRITTEN_PASSPHRASE
from tests.compatibility.write_package import synthetic
from tests.helpers import FIXTURES, RUST, fails, rust_manifest

FIXTURE = (FIXTURES / "v1-recovery-synthetic.age").read_bytes()
SNAPSHOT = (FIXTURES / "v1-structural.sqlite").read_bytes()
PASSPHRASE = b"public synthetic recovery passphrase"
STANZA = b"-> scrypt sLGys7S1tre4ubq7vL2+vw 18\n"
CHUNK = 64 * 1024
FORMAT = RecoveryErrorKind.FORMAT
FAILED = RecoveryErrorKind.DECRYPTION_FAILED


def decrypt(
    data: bytes, passphrase: bytes = PASSPHRASE, *, length: int | None = None, prefix: bytes = b""
) -> bytes:
    output = io.BytesIO()
    written = decrypt_package(
        passphrase,
        (prefix or data)[:4096],
        len(data) if length is None else length,
        io.BytesIO(data),
        output,
    )
    assert written == len(output.getvalue())
    return output.getvalue()


@cache
def encrypt(plaintext: bytes, passphrase: bytes = PASSPHRASE) -> bytes:
    output = io.BytesIO()
    encrypt_package(passphrase, io.BytesIO(plaintext), output)
    return output.getvalue()


def header_len(data: bytes) -> int:
    return preflight_recovery_header(data[:4096], len(data)).header_len


@pytest.fixture
def no_derivation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail the test if the package reaches scrypt."""

    def refuse(*_: object) -> None:
        raise AssertionError("scrypt ran")

    monkeypatch.setattr(package, "derive_scrypt_key", refuse)


def test_decrypts_the_independent_package() -> None:
    assert decrypt(FIXTURE) == SNAPSHOT


def test_decrypts_a_package_from_the_rust_version() -> None:
    passphrase = rust_manifest()["recovery_passphrase"].encode()
    data = (RUST / "rust-cli-recovery.age").read_bytes()
    assert decrypt(data, passphrase).startswith(b"SQLite format 3\0")


def test_an_independent_reader_decrypts_our_package(tmp_path: Path) -> None:
    write_package.main(tmp_path)
    data = (tmp_path / "recovery.age").read_bytes()
    opened = age_fixture.decrypt(WRITTEN_PASSPHRASE, data)
    assert opened == (tmp_path / "recovery.bin").read_bytes()


@pytest.mark.parametrize("length", [0, CHUNK, CHUNK + 1, 200 * 1024 + 123])
def test_round_trips_across_chunk_boundaries(length: int) -> None:
    plaintext = synthetic(length)
    data = encrypt(plaintext)
    header = preflight_recovery_header(data[:4096], len(data))
    assert header.max_plaintext_len == length
    text = data[: header.header_len]
    assert text.startswith(b"age-encryption.org/v1\n-> scrypt ")
    assert b" 18\n" in text
    assert decrypt(data) == plaintext


def test_uses_fresh_salt_and_keys_for_each_package() -> None:
    first, second = encrypt(b"synthetic"), encrypt.__wrapped__(b"synthetic")
    size = header_len(first)
    assert first[:size] != second[:size]
    assert first[size:] != second[size:]


def swap_case(data: bytes, start: int) -> bytes:
    """Change a letter at or after ``start``, keeping base64 valid."""
    at = next(i for i in range(start, len(data)) if data[i : i + 1].isalpha())
    return data[:at] + data[at : at + 1].swapcase() + data[at + 1 :]


def flip(data: bytes, index: int) -> bytes:
    changed = bytearray(data)
    changed[index] ^= 1
    return bytes(changed)


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(swap_case(FIXTURE, FIXTURE.index(STANZA) + 12), id="salt"),
        pytest.param(swap_case(FIXTURE, FIXTURE.index(b"--- ") + 5), id="mac"),
        pytest.param(flip(FIXTURE, header_len(FIXTURE)), id="nonce"),
        pytest.param(flip(FIXTURE, -5), id="payload"),
        pytest.param(FIXTURE[:-1], id="short-1"),
        pytest.param(FIXTURE[:-17], id="short-17"),
        pytest.param(FIXTURE + b"\0", id="appended"),
    ],
)
def test_rejects_altered_packages(data: bytes) -> None:
    with fails(FAILED):
        decrypt(data)


def test_rejects_a_wrong_passphrase() -> None:
    with fails(FAILED):
        decrypt(FIXTURE, b"wrong synthetic passphrase")


def test_rejects_a_stream_truncated_or_extended_at_a_chunk_boundary() -> None:
    plaintext = synthetic(CHUNK + 1)
    data = encrypt(plaintext)
    assert decrypt(data) == plaintext
    # Without its last one-byte chunk, the stream ends on a full chunk that
    # was not sealed as the last one.
    truncated = data[:-17]
    assert preflight_recovery_header(truncated[:4096], len(truncated)).max_plaintext_len == CHUNK
    for changed in (truncated, data + data[-17:], data[:-17] + data[-16:]):
        with fails(FAILED):
            decrypt(changed)


@pytest.mark.usefixtures("no_derivation")
def test_rejects_unsupported_headers_before_derivation() -> None:
    start = FIXTURE.index(STANZA)
    stanza = FIXTURE[start : FIXTURE.index(b"\n", start + len(STANZA)) + 1]
    for old, new, kind in (
        (b" 18\n", b" 19\n", FormatErrorKind.INVALID_PARAMETERS),
        (b" 18\n", b" 22\n", FormatErrorKind.INVALID_PARAMETERS),
        (b"--- ", stanza + b"--- ", FormatErrorKind.MALFORMED),
        (b"-> scrypt ", b"-> X25519 ", FormatErrorKind.UNSUPPORTED_ALGORITHM),
        # The hybrid post-quantum recipient is outside the v1 profile too.
        (b"-> scrypt ", b"-> mlkem768x25519 ", FormatErrorKind.UNSUPPORTED_ALGORITHM),
    ):
        with fails(FORMAT, FormatError(kind)):
            decrypt(FIXTURE.replace(old, new, 1))


@pytest.mark.usefixtures("no_derivation")
def test_binds_the_stream_to_the_preflighted_prefix() -> None:
    altered = FIXTURE.replace(b" 18\n", b" 19\n", 1)
    with fails(FORMAT, FormatError(FormatErrorKind.MALFORMED)):
        decrypt(altered, prefix=FIXTURE)


def test_binds_the_stream_to_the_declared_length() -> None:
    with fails(FORMAT, FormatError(FormatErrorKind.TRUNCATED)):
        decrypt(FIXTURE, length=len(FIXTURE) + 16)
    with fails(FORMAT, FormatError(FormatErrorKind.MALFORMED)):
        decrypt(FIXTURE + b"x", length=len(FIXTURE))


@pytest.mark.usefixtures("no_derivation")
@pytest.mark.parametrize("passphrase", [b"", b"a" * 1025, b"\xff\xfea", b"a\xc3"])
def test_rejects_invalid_passphrases(passphrase: bytes) -> None:
    with fails(RecoveryErrorKind.INVALID_PASSPHRASE):
        encrypt(b"synthetic", passphrase)
    with fails(RecoveryErrorKind.INVALID_PASSPHRASE):
        decrypt(FIXTURE, passphrase)


def test_passphrases_are_not_normalized() -> None:
    longest = "\u00e9".encode() * 512
    assert decrypt(encrypt(b"synthetic", longest), longest) == b"synthetic"
    # Canonically equivalent forms are different passphrases.
    with fails(FAILED):
        decrypt(encrypt(b"synthetic", "e\u0301".encode()), "\u00e9".encode())


@dataclass
class Failing:
    """Input and output that fail with an operating system error."""

    code: int

    def read(self, _: int) -> bytes:
        raise OSError(self.code, "synthetic")

    def write(self, _: bytes) -> None:
        raise OSError(self.code, "synthetic")


def test_reports_input_and_output_failures() -> None:
    failing = Failing(errno.EACCES)
    expected = RecoveryErrorKind.IO, IoKind.PERMISSION_DENIED
    source = io.BytesIO(FIXTURE)
    with fails(*expected):
        decrypt_package(PASSPHRASE, FIXTURE[:4096], len(FIXTURE), source, failing)
    with fails(*expected):
        decrypt_package(PASSPHRASE, FIXTURE[:4096], len(FIXTURE), failing, io.BytesIO())
    with fails(*expected):
        encrypt_package(PASSPHRASE, failing, io.BytesIO())
    with fails(*expected):
        encrypt_package(PASSPHRASE, io.BytesIO(), failing)


def test_enforces_the_plaintext_limit_while_streaming() -> None:
    with fails(RecoveryErrorKind.TOO_LARGE):
        decrypt_package(
            PASSPHRASE, FIXTURE[:4096], len(FIXTURE), io.BytesIO(FIXTURE), io.BytesIO(), 16383
        )
    with fails(RecoveryErrorKind.TOO_LARGE):
        encrypt_package(PASSPHRASE, io.BytesIO(bytes(CHUNK + 1)), io.BytesIO(), CHUNK)
    encrypt_package(PASSPHRASE, io.BytesIO(bytes(CHUNK)), io.BytesIO(), CHUNK)


@pytest.mark.slow
def test_refuses_snapshots_over_one_gibibyte() -> None:
    class Zeros:
        left = (1 << 30) + 1

        def read(self, size: int) -> bytes:
            size = min(size, self.left)
            self.left -= size
            return bytes(size)

    class Sink:
        def write(self, _: bytes) -> None: ...

    with fails(RecoveryErrorKind.TOO_LARGE):
        encrypt_package(PASSPHRASE, Zeros(), Sink())


def test_errors_display_without_data() -> None:
    for kind in RecoveryErrorKind:
        assert str(RecoveryError(kind))
    error = RecoveryError(FORMAT, FormatError(FormatErrorKind.MALFORMED))
    assert str(error) == f"unsupported recovery package: {FormatErrorKind.MALFORMED.value}"
