"""Exit codes, and the mapping from typed library failures to fixed messages.

Messages are written here rather than forwarded from libraries, so they never
carry secrets, record contents, or engine diagnostics.
"""

import enum
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from lorexisvault.core import VaultError, VaultErrorKind
from lorexisvault.crypto import CryptoError
from lorexisvault.entries import EntryError
from lorexisvault.entries.errors import EntryErrorKind, EntryField
from lorexisvault.generator import MAX_GENERATED_LENGTH, MIN_GENERATED_LENGTH
from lorexisvault.generator.password import PasswordError, PasswordErrorKind
from lorexisvault.recovery import (
    RecoveryError,
    RecoveryErrorKind,
    TransferError,
    TransferErrorKind,
)
from lorexisvault.storage import StorageError, StorageErrorKind
from lorexisvault.utilities.errors import IoKind, KindError


class Exit(enum.IntEnum):
    OK = 0
    RUNTIME = 1
    """A runtime, file, or vault error."""
    USAGE = 2
    """Invalid arguments, or malformed or missing input: an empty or over-long
    new passphrase, a mismatched confirmation, a malformed recovery
    passphrase, or unread standard input lines."""
    AUTH = 3
    """The passphrase did not unlock the vault."""
    CONFLICT = 4
    """The target already exists, or the vault changed during the command."""
    NOT_FOUND = 5
    """The vault or entry does not exist."""


class CliError(Exception):
    """A failure with its exit code and a message that is safe to print."""

    def __init__(self, code: Exit, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def runtime(message: str) -> CliError:
    return CliError(Exit.RUNTIME, message)


def not_found(message: str) -> CliError:
    return CliError(Exit.NOT_FOUND, message)


def conflict(message: str) -> CliError:
    return CliError(Exit.CONFLICT, message)


def rejected(message: str) -> CliError:
    """Invalid input that is not about the arguments themselves."""
    return CliError(Exit.USAGE, message)


def usage(detail: str) -> CliError:
    """A usage error with a detail that must not contain user input."""
    return rejected(f"Unsupported arguments: {detail}. Run lvault --help for usage.")


def unsupported() -> CliError:
    """The generic usage error for unrecognized input."""
    return rejected("Unsupported arguments. Run lvault --help for usage.")


_CHANGED = (
    Exit.CONFLICT,
    "the vault changed while this command ran; nothing was written, retry the command",
)
_NO_UNLOCK = (Exit.AUTH, "could not unlock the vault: wrong passphrase or damaged key data")

_VAULT = {
    VaultErrorKind.UNLOCK_FAILED: _NO_UNLOCK,
    VaultErrorKind.INVALID_PASSPHRASE: _NO_UNLOCK,
    VaultErrorKind.CONFLICT: _CHANGED,
    VaultErrorKind.RECORD_NOT_FOUND: (Exit.NOT_FOUND, "entry not found"),
    VaultErrorKind.INTEGRITY_FAILURE: (Exit.RUNTIME, "vault integrity check failed"),
    VaultErrorKind.FORMAT: (Exit.RUNTIME, "vault data is malformed or unsupported"),
    VaultErrorKind.TOO_MANY_RECORDS: (Exit.RUNTIME, "the vault entry limit is reached"),
    VaultErrorKind.GENERATION_EXHAUSTED: (Exit.RUNTIME, "the key generation cannot advance"),
    VaultErrorKind.CRYPTO: (Exit.RUNTIME, "a cryptographic operation failed"),
}
_STORAGE = {
    StorageErrorKind.ALREADY_EXISTS: (
        Exit.CONFLICT,
        "a file or journal already exists at the destination",
    ),
    StorageErrorKind.NOT_FOUND: (Exit.NOT_FOUND, "vault file not found"),
    StorageErrorKind.CONFLICT: _CHANGED,
    StorageErrorKind.WRONG_FORMAT: (Exit.RUNTIME, "the file is not a LorexisVault vault"),
    StorageErrorKind.UNSUPPORTED_VERSION: (
        Exit.RUNTIME,
        "the vault format version is not supported",
    ),
    StorageErrorKind.INVALID_SCHEMA: (
        Exit.RUNTIME,
        "the vault database schema is not the v1 schema",
    ),
    StorageErrorKind.BUSY: (Exit.RUNTIME, "the vault is locked by another process"),
    StorageErrorKind.FORMAT: (Exit.RUNTIME, "the vault file is malformed"),
    StorageErrorKind.RESERVED_NAME: (
        Exit.USAGE,
        "the destination name is reserved (it looks like a SQLite sidecar or a temporary file)",
    ),
    StorageErrorKind.UNEXPECTED_SIDECAR: (
        Exit.RUNTIME,
        "a -wal or -shm file sits next to the vault; move it away after checking what created it",
    ),
    StorageErrorKind.TOO_LARGE: (
        Exit.RUNTIME,
        "the change would make the vault larger than 1 GiB; nothing was written",
    ),
}
_RECOVERY = {
    RecoveryErrorKind.DECRYPTION_FAILED: (
        Exit.AUTH,
        "could not decrypt the recovery package: wrong recovery passphrase or a damaged package",
    ),
    RecoveryErrorKind.INVALID_PASSPHRASE: (
        Exit.USAGE,
        "the recovery passphrase must be 1 to 1024 bytes of UTF-8",
    ),
    RecoveryErrorKind.TOO_LARGE: (Exit.RUNTIME, "the vault is too large for a recovery package"),
    RecoveryErrorKind.FORMAT: (
        Exit.RUNTIME,
        "the file is not a supported LorexisVault recovery package",
    ),
}
_ENTRY = {
    EntryErrorKind.TOO_LARGE: "the entry would exceed the 64 KiB limit; nothing was changed",
    EntryErrorKind.TOO_MANY_CUSTOM_FIELDS: (
        "an entry holds at most 32 custom fields; nothing was changed"
    ),
}


def from_library(error: KindError[Any]) -> CliError:
    """The error printed for a failure of a lower layer."""
    match error:
        case TransferError(detail=KindError() as cause):
            return from_library(cause)
        case VaultError():
            return CliError(*_VAULT[error.kind])
        case StorageError(kind=StorageErrorKind.IO, detail=IoKind() as io):
            return runtime(f"file system error: {io.value}")
        case StorageError(kind=StorageErrorKind.SQLITE, detail=int() as code):
            return runtime(f"storage engine error {code}")
        case StorageError() if found := _STORAGE.get(error.kind):
            return CliError(*found)
        case RecoveryError(detail=IoKind() as io) | TransferError(detail=IoKind() as io):
            return runtime(f"could not read or write a file: {io.value}")
        case RecoveryError() if found := _RECOVERY.get(error.kind):
            return CliError(*found)
        case TransferError(kind=TransferErrorKind.ALREADY_EXISTS):
            return conflict("a file already exists at the destination")
        case EntryError(detail=EntryField() as field):
            return usage(f"invalid {field.value} value")
        case EntryError(kind=EntryErrorKind.TOO_MANY_TAGS):
            return usage("too many tags")
        case EntryError() if text := _ENTRY.get(error.kind):
            return rejected(text)
        case EntryError():
            return runtime("a vault record is not a supported credential entry")
        case PasswordError(kind=PasswordErrorKind.INVALID_LENGTH):
            return usage(f"--length must be {MIN_GENERATED_LENGTH} to {MAX_GENERATED_LENGTH}")
        case PasswordError(kind=PasswordErrorKind.NO_CLASSES):
            return usage("select at least one character class")
        case PasswordError():
            return runtime("operating system randomness unavailable")
        case CryptoError():
            return runtime("a cryptographic operation failed")
        case TransferError():
            return runtime("the recovery operation failed")
    return runtime("vault operation failed")


@contextmanager
def translated() -> Iterator[None]:
    """Report failures of the lower layers as a :class:`CliError`."""
    try:
        yield
    except KindError as error:
        raise from_library(error) from None
