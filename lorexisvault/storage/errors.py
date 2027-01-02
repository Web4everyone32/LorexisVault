"""Storage failures. They never carry row contents, SQL text, or messages."""

import enum
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager

from lorexisvault.utilities.errors import IoKind, KindError, io_kind, sqlite_code
from lorexisvault.vault_format import FormatError, FormatErrorKind


class StorageErrorKind(enum.Enum):
    ALREADY_EXISTS = "vault file or journal already exists"
    NOT_FOUND = "vault file not found"
    WRONG_FORMAT = "not a LorexisVault database"
    UNSUPPORTED_VERSION = "unsupported vault schema version"
    INVALID_SCHEMA = "vault schema deviates from the v1 schema"
    CONFLICT = "vault changed since the snapshot was loaded"
    """The stored vault differs from the snapshot the change was based on."""
    BUSY = "vault is locked by another connection"
    FORMAT = "vault format error"
    """The detail is the :class:`FormatError`."""
    IO = "file system error"
    """The detail is the :class:`IoKind`."""
    SQLITE = "SQLite error code"
    """The detail is the extended result code."""
    RESERVED_NAME = "destination name ends in -journal, -wal, or -shm, or is a temporary file name"
    """SQLite could treat the file as a sidecar of another database and delete
    it, or the cleanup of stale temporaries could remove it."""
    UNEXPECTED_SIDECAR = "unexpected -wal or -shm file next to the vault"
    """v1 vaults never use write-ahead logging, so the file is not the vault's
    and is not removed."""
    TOO_LARGE = "change would exceed the 1 GiB vault file limit or the disk is full"
    """Nothing was written."""


class StorageError(KindError[StorageErrorKind]):
    """A storage operation failed."""

    def __str__(self) -> str:
        text = super().__str__()
        match self.detail:
            case None:
                return text
            case IoKind() as kind:
                return f"{text}: {kind.value}"
            case int() as code:
                return f"{text} {code}"
            case other:
                return f"{text}: {other}"


def format_failure(kind: FormatErrorKind) -> StorageError:
    return StorageError(StorageErrorKind.FORMAT, FormatError(kind))


def io_failure(kind: IoKind) -> StorageError:
    return StorageError(StorageErrorKind.IO, kind)


def from_os(error: OSError) -> StorageError:
    match io_kind(error):
        case IoKind.ALREADY_EXISTS:
            return StorageError(StorageErrorKind.ALREADY_EXISTS)
        case IoKind.NOT_FOUND:
            return StorageError(StorageErrorKind.NOT_FOUND)
        case kind:
            return io_failure(kind)


def from_sqlite(error: sqlite3.Error) -> StorageError:
    code = sqlite_code(error)
    match code & 0xFF:
        case sqlite3.SQLITE_BUSY | sqlite3.SQLITE_LOCKED:
            return StorageError(StorageErrorKind.BUSY)
        case sqlite3.SQLITE_NOTADB:
            return StorageError(StorageErrorKind.WRONG_FORMAT)
        case sqlite3.SQLITE_FULL:
            return StorageError(StorageErrorKind.TOO_LARGE)
        case sqlite3.SQLITE_CANTOPEN if code == sqlite3.SQLITE_CANTOPEN:
            return StorageError(StorageErrorKind.NOT_FOUND)
        case _:
            return StorageError(StorageErrorKind.SQLITE, code)


@contextmanager
def translated() -> Iterator[None]:
    """Report failures of the system, SQLite, and the format checks."""
    try:
        yield
    except FormatError as error:
        raise StorageError(StorageErrorKind.FORMAT, error) from None
    except OSError as error:
        raise from_os(error) from None
    except sqlite3.Error as error:
        raise from_sqlite(error) from None
