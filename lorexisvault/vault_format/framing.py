"""Checks of the public bytes at the start of a vault or recovery file."""

from .errors import FormatError, FormatErrorKind

SQLITE_MAGIC = b"SQLite format 3\0"
SQLITE_HEADER_BYTES = 100
APPLICATION_ID = b"LVLT"
AGE_V1 = b"age-encryption.org/v1\n"
AGE_PREFIX = b"age-encryption.org/"
SQLITE_PAGE_SIZE = 4096
MAX_VAULT_BYTES = 1 << 30
MAX_RECOVERY_BYTES = MAX_VAULT_BYTES + (1 << 20)


def preflight_snapshot(header: bytes, file_len: int) -> None:
    """Check a closed, standalone v1 SQLite snapshot using its first 100 bytes.

    Supply the length from the same stable file handle. This does not read the
    SQLite pages, inspect sidecars, or authenticate the vault.

    Raises :class:`FormatError` if the header, version, or declared size
    differs from the v1 snapshot profile.
    """
    if len(header) < SQLITE_HEADER_BYTES or file_len < SQLITE_HEADER_BYTES:
        raise FormatError(FormatErrorKind.TRUNCATED)
    if file_len > MAX_VAULT_BYTES:
        raise FormatError(FormatErrorKind.TOO_LARGE)
    if not header.startswith(SQLITE_MAGIC) or header[68:72] != APPLICATION_ID:
        raise FormatError(FormatErrorKind.WRONG_FORMAT)
    if header[60:64] != (1).to_bytes(4):
        raise FormatError(FormatErrorKind.UNSUPPORTED_VERSION)
    page_count = int.from_bytes(header[28:32])
    if (
        header[16:18] != SQLITE_PAGE_SIZE.to_bytes(2)
        or header[18:21] != bytes([1, 1, 0])
        or header[21:24] != bytes([64, 32, 32])
        or header[24:28] != header[92:96]
        or header[44:48] != (4).to_bytes(4)
        or header[56:60] != (1).to_bytes(4)
        or header[72:92] != bytes(20)
        or page_count == 0
        or page_count * SQLITE_PAGE_SIZE != file_len
    ):
        raise FormatError(FormatErrorKind.INVALID_SNAPSHOT)


def preflight_recovery(prefix: bytes, file_len: int) -> None:
    """Check the binary age v1 marker and overall recovery file size.

    This does not decode recipient stanzas, open the package, or verify its
    authentication tag. Supply the length from the same stable file handle.
    """
    if file_len <= len(AGE_V1) or len(prefix) < len(AGE_V1):
        raise FormatError(FormatErrorKind.TRUNCATED)
    if file_len > MAX_RECOVERY_BYTES:
        raise FormatError(FormatErrorKind.TOO_LARGE)
    if prefix.startswith(AGE_V1):
        return
    if prefix.startswith(AGE_PREFIX):
        raise FormatError(FormatErrorKind.UNSUPPORTED_VERSION)
    raise FormatError(FormatErrorKind.WRONG_FORMAT)
