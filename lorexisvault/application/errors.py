"""Errors shown to the user, and the mapping from library failures to them.

They never contain a secret, an entry title, or a full path. Library messages
are dropped here.
"""

import enum
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from lorexisvault.core import VaultError, VaultErrorKind
from lorexisvault.crypto import CryptoError
from lorexisvault.generator.password import PasswordError, PasswordErrorKind
from lorexisvault.recovery import (
    RecoveryError,
    RecoveryErrorKind,
    TransferError,
    TransferErrorKind,
)
from lorexisvault.storage import StorageError, StorageErrorKind
from lorexisvault.utilities.errors import KindError
from lorexisvault.vault_format import FormatError, FormatErrorKind


class ErrorCode(enum.Enum):
    """A stable code that the interface maps to its own wording."""

    LOCKED = "locked"
    """The operation needs an unlocked vault."""
    NOTHING_CHOSEN = "nothingChosen"
    """No vault, package, or destination has been chosen."""
    WRONG_PASSPHRASE = "wrongPassphrase"
    """The passphrase is wrong, or the vault header was altered. The two
    cannot be told apart."""
    WRONG_RECOVERY_PASSPHRASE = "wrongRecoveryPassphrase"
    """The recovery passphrase is wrong or the package was altered."""
    WEAK_PASSPHRASE = "weakPassphrase"
    """A new passphrase is too short or too long."""
    NOT_FOUND = "notFound"
    """The entry no longer exists."""
    CONFLICT = "conflict"
    """Another program changed the vault. It has been reloaded; the change
    that was being saved was not applied."""
    BUSY = "busy"
    """Another program holds the vault file."""
    DIALOG_OPEN = "dialogOpen"
    """A file dialog of this application is already open."""
    ALREADY_EXISTS = "alreadyExists"
    """A file already exists at the destination."""
    UNSUPPORTED_FILE = "unsupportedFile"
    """The file is not a vault or package this version can open."""
    DAMAGED = "damaged"
    """Stored data failed authentication or decoding."""
    INVALID_INPUT = "invalidInput"
    """A field is missing, too long, or malformed. The error names it."""
    IO = "io"
    """Reading or writing a file failed."""
    CLIPBOARD = "clipboard"
    """The operating system clipboard refused the operation."""
    INTERNAL = "internal"
    """Anything else."""


class AppError(KindError[ErrorCode]):
    """An error with its code and, for ``INVALID_INPUT``, the field."""

    def __init__(self, kind: ErrorCode, field: str | None = None) -> None:
        super().__init__(kind, field)
        self.field = field

    def __str__(self) -> str:
        return f"{self.kind.value} ({self.field})" if self.field else str(self.kind.value)


def invalid(field: str) -> AppError:
    return AppError(ErrorCode.INVALID_INPUT, field)


_UNSUPPORTED_FORMATS = {
    FormatErrorKind.TRUNCATED,
    FormatErrorKind.WRONG_FORMAT,
    FormatErrorKind.UNSUPPORTED_VERSION,
    FormatErrorKind.UNSUPPORTED_ALGORITHM,
}
_VAULT = {
    # New passphrases are checked before any vault operation, so an invalid
    # one here counts as a wrong one.
    VaultErrorKind.UNLOCK_FAILED: ErrorCode.WRONG_PASSPHRASE,
    VaultErrorKind.INVALID_PASSPHRASE: ErrorCode.WRONG_PASSPHRASE,
    VaultErrorKind.INTEGRITY_FAILURE: ErrorCode.DAMAGED,
    VaultErrorKind.CONFLICT: ErrorCode.CONFLICT,
    VaultErrorKind.RECORD_NOT_FOUND: ErrorCode.NOT_FOUND,
}
_STORAGE = {
    StorageErrorKind.ALREADY_EXISTS: ErrorCode.ALREADY_EXISTS,
    StorageErrorKind.WRONG_FORMAT: ErrorCode.UNSUPPORTED_FILE,
    StorageErrorKind.UNSUPPORTED_VERSION: ErrorCode.UNSUPPORTED_FILE,
    StorageErrorKind.INVALID_SCHEMA: ErrorCode.UNSUPPORTED_FILE,
    StorageErrorKind.UNEXPECTED_SIDECAR: ErrorCode.UNSUPPORTED_FILE,
    StorageErrorKind.CONFLICT: ErrorCode.CONFLICT,
    StorageErrorKind.BUSY: ErrorCode.BUSY,
    # A missing file is an I/O failure: NOT_FOUND is about entries.
    StorageErrorKind.NOT_FOUND: ErrorCode.IO,
    StorageErrorKind.IO: ErrorCode.IO,
    StorageErrorKind.SQLITE: ErrorCode.IO,
    StorageErrorKind.TOO_LARGE: ErrorCode.IO,
}
_RECOVERY = {
    RecoveryErrorKind.INVALID_PASSPHRASE: ErrorCode.WRONG_RECOVERY_PASSPHRASE,
    RecoveryErrorKind.DECRYPTION_FAILED: ErrorCode.WRONG_RECOVERY_PASSPHRASE,
    RecoveryErrorKind.FORMAT: ErrorCode.UNSUPPORTED_FILE,
    RecoveryErrorKind.TOO_LARGE: ErrorCode.UNSUPPORTED_FILE,
    RecoveryErrorKind.IO: ErrorCode.IO,
}
_TRANSFER = {
    TransferErrorKind.ALREADY_EXISTS: ErrorCode.ALREADY_EXISTS,
    TransferErrorKind.IO: ErrorCode.IO,
}
_PASSWORD_FIELDS = {
    PasswordErrorKind.INVALID_LENGTH: "length",
    PasswordErrorKind.NO_CLASSES: "classes",
}


def from_library(error: KindError[Any]) -> AppError:
    """The error shown for a failure of a lower layer."""
    code: ErrorCode | None = None
    match error:
        case TransferError(detail=KindError() as cause) | (
            VaultError(detail=FormatError() as cause) | StorageError(detail=FormatError() as cause)
        ):
            return from_library(cause)
        case FormatError():
            unsupported = error.kind in _UNSUPPORTED_FORMATS
            code = ErrorCode.UNSUPPORTED_FILE if unsupported else ErrorCode.DAMAGED
        case StorageError(kind=StorageErrorKind.RESERVED_NAME):
            return invalid("destination")
        case StorageError(kind=StorageErrorKind.SQLITE, detail=int() as detail) if (
            detail & 0xFF == sqlite3.SQLITE_CORRUPT
        ):
            code = ErrorCode.DAMAGED
        case PasswordError() if field := _PASSWORD_FIELDS.get(error.kind):
            return invalid(field)
        case VaultError():
            code = _VAULT.get(error.kind)
        case StorageError():
            code = _STORAGE.get(error.kind)
        case RecoveryError():
            code = _RECOVERY.get(error.kind)
        case TransferError():
            code = _TRANSFER.get(error.kind)
    return AppError(code or ErrorCode.INTERNAL)


@contextmanager
def translated() -> Iterator[None]:
    """Report failures of the lower layers as an :class:`AppError`."""
    try:
        yield
    except (
        CryptoError,
        FormatError,
        PasswordError,
        RecoveryError,
        StorageError,
        TransferError,
        VaultError,
    ) as error:
        raise from_library(error) from None
