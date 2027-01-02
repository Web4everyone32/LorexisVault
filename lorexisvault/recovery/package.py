"""Encryption and decryption of v1 recovery packages.

A package is a binary age v1 file with exactly one scrypt recipient at work
factor 18. This module implements only that profile of the published format, on
the primitives of :mod:`lorexisvault.crypto`:

- The passphrase and a random salt give a wrapping key through scrypt, which
  seals a random 16-byte file key with ChaCha20-Poly1305.
- HKDF-SHA-256 derives from the file key one key for the header's HMAC and,
  with a random nonce, one for the payload.
- The payload is split into 64 KiB chunks. Each is sealed under a nonce made
  of its number and a flag that marks the last one, so chunks cannot be
  reordered, dropped, or appended.

See ``docs/security/RECOVERY_MODEL.md``.
"""

import base64
import enum
from itertools import count
from typing import Protocol

from lorexisvault.crypto import (
    ChunkCipher,
    CryptoError,
    SecretBuffer,
    derive_scrypt_key,
    derive_subkey,
    hmac_sha256,
    random_bytes,
    same_bytes,
)
from lorexisvault.utilities.errors import KindError, io_kind
from lorexisvault.utilities.text import decode_utf8
from lorexisvault.vault_format import (
    MAX_RECOVERY_PLAINTEXT_BYTES,
    RECOVERY_WORK_FACTOR,
    FormatError,
    FormatErrorKind,
    preflight_recovery_header,
)

MAX_PASSPHRASE_BYTES = 1024
"""Bound shared by the recovery and vault passphrase profiles."""
_WORK_FACTOR = int(RECOVERY_WORK_FACTOR)
_INTRO = b"age-encryption.org/v1\n"
_SCRYPT_LABEL = b"age-encryption.org/v1/scrypt"
_FILE_KEY_BYTES = 16
_SALT_BYTES = 16
_NONCE_BYTES = 16
_CHUNK_BYTES = 64 * 1024
_TAG_BYTES = 16
_ZERO_NONCE = bytes(12)


class RecoveryErrorKind(enum.Enum):
    INVALID_PASSPHRASE = "recovery passphrase must be 1 to 1024 bytes of UTF-8"
    FORMAT = "unsupported recovery package"
    """The public layout is outside the profile. The detail is the
    :class:`FormatError`."""
    DECRYPTION_FAILED = "recovery package authentication failed"
    """A wrong passphrase, or an altered, truncated, or extended package."""
    TOO_LARGE = "recovery payload exceeds the supported size limit"
    IO = "recovery package I/O failed"
    """The detail is the :class:`IoKind`."""
    ENCRYPTION_FAILED = "recovery package encryption failed"


class RecoveryError(KindError[RecoveryErrorKind]):
    """A recovery package operation failed."""


class Reader(Protocol):
    def read(self, size: int, /) -> bytes: ...


class Writer(Protocol):
    def write(self, data: bytes, /) -> object: ...


def valid_passphrase(passphrase: bytes | bytearray) -> bool:
    """Check the bounds that both passphrase profiles share."""
    return (
        0 < len(passphrase) <= MAX_PASSPHRASE_BYTES and decode_utf8(bytes(passphrase)) is not None
    )


def encrypt_package(
    passphrase: bytes | bytearray,
    snapshot: Reader,
    output: Writer,
    limit: int = MAX_RECOVERY_PLAINTEXT_BYTES,
) -> None:
    """Encrypt a v1 SQLite snapshot as a v1 recovery package.

    The passphrase is used as exact UTF-8 bytes without normalization. The
    snapshot is streamed and not validated; supply a closed, validated one. On
    any error the bytes already written are an incomplete package and must be
    discarded.
    """
    _require_passphrase(passphrase)
    try:
        salt, nonce = random_bytes(_SALT_BYTES), random_bytes(_NONCE_BYTES)
        file_key = SecretBuffer(random_bytes(_FILE_KEY_BYTES))
    except CryptoError:
        raise RecoveryError(RecoveryErrorKind.ENCRYPTION_FAILED) from None
    with derive_scrypt_key(passphrase, _SCRYPT_LABEL + salt, _WORK_FACTOR) as wrapping_key:
        body = ChunkCipher(wrapping_key).seal(_ZERO_NONCE, file_key)
    header = b"%s-> scrypt %s %d\n%s\n---" % (_INTRO, _encode(salt), _WORK_FACTOR, _encode(body))
    _write(output, b"%s %s\n%s" % (header, _encode(_header_mac(file_key, header)), nonce))

    with derive_subkey(file_key, nonce, b"payload") as payload_key:
        cipher = ChunkCipher(payload_key)
    total = 0
    chunk = _read_exact(snapshot, _CHUNK_BYTES)
    for number in count():
        total += len(chunk)
        if total > limit:
            raise RecoveryError(RecoveryErrorKind.TOO_LARGE)
        following = _read_exact(snapshot, _CHUNK_BYTES) if len(chunk) == _CHUNK_BYTES else b""
        _write(output, cipher.seal(_nonce(number, not following), chunk))
        if not following:
            return
        chunk = following


def decrypt_package(
    passphrase: bytes | bytearray,
    prefix: bytes,
    length: int,
    package: Reader,
    output: Writer,
    limit: int = MAX_RECOVERY_PLAINTEXT_BYTES,
) -> int:
    """Decrypt a v1 recovery package into ``output`` and return its length.

    ``prefix`` holds at least the first 4096 bytes of the package, or all of
    it if shorter, and ``length`` is its length from the same stable file
    handle. ``package`` must yield the whole package from its first byte. The
    public header is checked before any scrypt work, and the bytes read must
    match the prefix and the length exactly.

    On any error the bytes already written are unauthenticated or incomplete,
    and the caller must discard them.
    """
    _require_passphrase(passphrase)
    try:
        layout = preflight_recovery_header(prefix, length)
    except FormatError as error:
        raise RecoveryError(RecoveryErrorKind.FORMAT, error) from None
    header = _read_all(package, layout.header_len)
    if header != prefix[: layout.header_len]:
        raise _format(FormatErrorKind.MALFORMED)
    file_key = _unwrap_file_key(passphrase, header)
    nonce = _read_all(package, _NONCE_BYTES)
    with derive_subkey(file_key, nonce, b"payload") as payload_key:
        cipher = ChunkCipher(payload_key)

    remaining = length - layout.header_len - _NONCE_BYTES
    total = 0
    for number in count():
        sealed = _read_all(package, min(remaining, _CHUNK_BYTES + _TAG_BYTES))
        remaining -= len(sealed)
        last = remaining == 0
        if last and _read_exact(package, 1):
            # Anything past the declared length is outside the package.
            raise _format(FormatErrorKind.MALFORMED)
        chunk = _open(cipher, _nonce(number, last), sealed)
        if total and not chunk:
            # Only an empty payload may have an empty last chunk.
            raise RecoveryError(RecoveryErrorKind.DECRYPTION_FAILED)
        total += len(chunk)
        if total > limit:
            raise RecoveryError(RecoveryErrorKind.TOO_LARGE)
        _write(output, chunk)
        if last:
            break
    return total


def _require_passphrase(passphrase: bytes | bytearray) -> None:
    if not valid_passphrase(passphrase):
        raise RecoveryError(RecoveryErrorKind.INVALID_PASSPHRASE)


def _unwrap_file_key(passphrase: bytes | bytearray, header: bytes) -> SecretBuffer:
    """Open the only recipient and authenticate the preflighted header."""
    _, stanza, body, mac, _ = header.split(b"\n")
    salt = _decode(stanza.split(b" ")[2])
    with derive_scrypt_key(passphrase, _SCRYPT_LABEL + salt, _WORK_FACTOR) as wrapping_key:
        file_key = SecretBuffer(_open(ChunkCipher(wrapping_key), _ZERO_NONCE, _decode(body)))
    signed = header[: header.rindex(b" ")]
    if not same_bytes(_header_mac(file_key, signed), _decode(mac[4:])):
        raise RecoveryError(RecoveryErrorKind.DECRYPTION_FAILED)
    return file_key


def _header_mac(file_key: SecretBuffer, header: bytes) -> bytes:
    with derive_subkey(file_key, None, b"header") as key:
        return hmac_sha256(key, header)


def _nonce(number: int, last: bool) -> bytes:
    """The chunk number as 11 bytes and a flag for the last chunk."""
    return number.to_bytes(11, "big") + bytes([last])


def _open(cipher: ChunkCipher, nonce: bytes, sealed: bytes) -> bytes:
    try:
        return cipher.open(nonce, sealed)
    except CryptoError:
        raise RecoveryError(RecoveryErrorKind.DECRYPTION_FAILED) from None


def _format(kind: FormatErrorKind) -> RecoveryError:
    return RecoveryError(RecoveryErrorKind.FORMAT, FormatError(kind))


def _encode(data: bytes) -> bytes:
    return base64.b64encode(data).rstrip(b"=")


def _decode(text: bytes) -> bytes:
    """Decode unpadded base64 that the preflight found canonical."""
    return base64.b64decode(text + b"=" * (-len(text) % 4), validate=True)


def _read_exact(source: Reader, size: int) -> bytes:
    """Read ``size`` bytes, or fewer only at the end of the input."""
    parts = []
    while size:
        try:
            part = source.read(size)
        except OSError as error:
            raise RecoveryError(RecoveryErrorKind.IO, io_kind(error)) from None
        if not part:
            break
        parts.append(part)
        size -= len(part)
    return b"".join(parts)


def _read_all(source: Reader, size: int) -> bytes:
    data = _read_exact(source, size)
    if len(data) != size:
        raise _format(FormatErrorKind.TRUNCATED)
    return data


def _write(output: Writer, data: bytes) -> None:
    try:
        output.write(data)
    except OSError as error:
        raise RecoveryError(RecoveryErrorKind.IO, io_kind(error)) from None
