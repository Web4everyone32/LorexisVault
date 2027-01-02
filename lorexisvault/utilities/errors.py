"""Typed failures that never carry secret or stored data.

Each layer has one exception class with a ``kind`` from its own enumeration.
Messages are fixed texts. Raise these outside ``except`` blocks when the
original exception could hold input, such as ``UnicodeDecodeError.object``.
"""

import enum
import errno
import sqlite3
from typing import Any


class KindError[K: enum.Enum](Exception):
    """A failure described by a member of an enumeration and an optional cause."""

    def __init__(self, kind: K, detail: object = None) -> None:
        super().__init__(kind, detail)
        self.kind = kind
        self.detail = detail

    def __str__(self) -> str:
        text = str(self.kind.value)
        match self.detail:
            case IoKind() as kind:
                return f"{text}: {kind.value}"
            case int() as code:
                return f"{text} {code}"
            case KindError() as cause:
                return f"{text}: {cause}"
            case _:
                return text

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, KindError)
            and type(other) is type(self)
            and other.kind is self.kind
            and other.detail == self.detail
        )

    def __hash__(self) -> int:
        return hash((type(self), self.kind))


class IoKind(enum.Enum):
    """The kind of an operating system failure, without its path or text."""

    NOT_FOUND = "entity not found"
    PERMISSION_DENIED = "permission denied"
    ALREADY_EXISTS = "entity already exists"
    INVALID_INPUT = "invalid input parameter"
    INVALID_DATA = "invalid data"
    INVALID_FILENAME = "invalid filename"
    NOT_A_DIRECTORY = "not a directory"
    IS_A_DIRECTORY = "is a directory"
    DIRECTORY_NOT_EMPTY = "directory not empty"
    READ_ONLY_FILESYSTEM = "read-only filesystem or storage medium"
    STORAGE_FULL = "no storage space"
    FILE_TOO_LARGE = "file too large"
    RESOURCE_BUSY = "resource busy"
    UNSUPPORTED = "unsupported"
    UNEXPECTED_EOF = "unexpected end of file"
    OTHER = "other error"


_ERRNO = {
    errno.ENOENT: IoKind.NOT_FOUND,
    errno.EACCES: IoKind.PERMISSION_DENIED,
    errno.EPERM: IoKind.PERMISSION_DENIED,
    errno.EEXIST: IoKind.ALREADY_EXISTS,
    errno.EINVAL: IoKind.INVALID_INPUT,
    errno.ENAMETOOLONG: IoKind.INVALID_FILENAME,
    errno.ENOTDIR: IoKind.NOT_A_DIRECTORY,
    errno.EISDIR: IoKind.IS_A_DIRECTORY,
    errno.ENOTEMPTY: IoKind.DIRECTORY_NOT_EMPTY,
    errno.EROFS: IoKind.READ_ONLY_FILESYSTEM,
    errno.ENOSPC: IoKind.STORAGE_FULL,
    errno.EFBIG: IoKind.FILE_TOO_LARGE,
    errno.EBUSY: IoKind.RESOURCE_BUSY,
    errno.ENOSYS: IoKind.UNSUPPORTED,
    errno.EOPNOTSUPP: IoKind.UNSUPPORTED,
    errno.ENOTSUP: IoKind.UNSUPPORTED,
}


_INVALID_NAME_WINERRORS = (123, 206)
"""``ERROR_INVALID_NAME`` and ``ERROR_FILENAME_EXCED_RANGE``."""


def io_kind(error: OSError) -> IoKind:
    """Classify an operating system error."""
    if getattr(error, "winerror", None) in _INVALID_NAME_WINERRORS:
        return IoKind.INVALID_FILENAME
    return _ERRNO.get(error.errno or 0, IoKind.OTHER)


def sqlite_code(error: sqlite3.Error) -> int:
    """The extended result code of an SQLite error, or ``SQLITE_ERROR``."""
    code: Any = getattr(error, "sqlite_errorcode", None)
    return code if isinstance(code, int) else sqlite3.SQLITE_ERROR
