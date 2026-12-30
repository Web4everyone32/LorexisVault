"""Strict preflight of the v1 recovery package header.

The v1 profile is binary age v1 with exactly one scrypt stanza at work factor
18. This check runs on public bytes before any scrypt derivation or decryption
and rejects every other layout. It does not verify the header MAC or the
payload.
"""

import string
from dataclasses import dataclass

from .errors import FormatError, FormatErrorKind
from .framing import AGE_V1, preflight_recovery

MAX_RECOVERY_HEADER_BYTES = 4096
"""Largest accepted header, through the MAC line and its newline."""
MAX_RECOVERY_PLAINTEXT_BYTES = 1 << 30
"""Largest accepted decrypted payload."""
RECOVERY_WORK_FACTOR = b"18"
"""The only accepted scrypt work factor, log2(N)."""

PAYLOAD_NONCE_BYTES = 16
CHUNK_BYTES = 64 * 1024
TAG_BYTES = 16

_BASE64 = (string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/").encode()
_DIGITS = string.digits.encode()


@dataclass(frozen=True, slots=True)
class RecoveryHeader:
    """Public layout of an accepted recovery package header."""

    header_len: int
    """Header length through the newline after the MAC."""
    max_plaintext_len: int
    """Upper bound on the decrypted payload implied by the file length."""


def preflight_recovery_header(prefix: bytes, file_len: int) -> RecoveryHeader:
    """Check the exact v1 recovery header and the size implied by ``file_len``.

    Supply at least the first 4096 bytes, or the whole file if shorter, and
    the length from the same stable file handle.
    """
    preflight_recovery(prefix, file_len)
    lines = _Lines(prefix[:MAX_RECOVERY_HEADER_BYTES])
    if lines.next() != AGE_V1[:-1]:
        raise FormatError(FormatErrorKind.UNSUPPORTED_VERSION)
    stanza = lines.next()
    if not stanza.startswith(b"-> "):
        raise FormatError(FormatErrorKind.MALFORMED)
    kind, *arguments = stanza[3:].split(b" ")
    if not kind:
        raise FormatError(FormatErrorKind.MALFORMED)
    if kind != b"scrypt":
        raise FormatError(FormatErrorKind.UNSUPPORTED_ALGORITHM)
    if len(arguments) != 2:
        raise FormatError(FormatErrorKind.MALFORMED)
    salt, work_factor = arguments
    _check_base64(salt, 16)
    if not work_factor or any(byte not in _DIGITS for byte in work_factor):
        raise FormatError(FormatErrorKind.MALFORMED)
    if work_factor != RECOVERY_WORK_FACTOR:
        raise FormatError(FormatErrorKind.INVALID_PARAMETERS)
    # A 32-byte wrapped file key fits on one body line of 43 characters.
    _check_base64(lines.next(), 32)
    # A second stanza or any other line here is outside the profile.
    mac = lines.next()
    if not mac.startswith(b"--- "):
        raise FormatError(FormatErrorKind.MALFORMED)
    _check_base64(mac[4:], 32)

    payload = file_len - lines.offset
    if payload < PAYLOAD_NONCE_BYTES + TAG_BYTES:
        raise FormatError(FormatErrorKind.TRUNCATED)
    sealed = payload - PAYLOAD_NONCE_BYTES
    chunks = -(-sealed // (CHUNK_BYTES + TAG_BYTES))
    max_plaintext_len = sealed - chunks * TAG_BYTES
    if max_plaintext_len > MAX_RECOVERY_PLAINTEXT_BYTES:
        raise FormatError(FormatErrorKind.TOO_LARGE)
    return RecoveryHeader(lines.offset, max_plaintext_len)


class _Lines:
    def __init__(self, window: bytes) -> None:
        self._window = window
        self.offset = 0

    def next(self) -> bytes:
        """The next newline-terminated line without its newline."""
        end = self._window.find(b"\n", self.offset)
        if end < 0:
            raise FormatError(FormatErrorKind.MALFORMED)
        line = self._window[self.offset : end]
        self.offset = end + 1
        return line


def _check_base64(text: bytes, length: int) -> None:
    """Require canonical unpadded standard base64 of exactly ``length`` bytes."""
    if len(text) != -(-length * 4 // 3) or any(byte not in _BASE64 for byte in text):
        raise FormatError(FormatErrorKind.MALFORMED)
    # Unused low bits of the final character must be zero.
    unused_bits = {0: 0, 1: 4, 2: 2}[length % 3]
    if _BASE64.index(text[-1]) & ((1 << unused_bits) - 1):
        raise FormatError(FormatErrorKind.MALFORMED)
