"""Failures of export, verification, and restore."""

import enum
from collections.abc import Iterator
from contextlib import contextmanager

from lorexisvault.core import VaultError
from lorexisvault.storage import StorageError, StorageErrorKind
from lorexisvault.utilities.errors import IoKind, KindError, io_kind

from .package import RecoveryError


class TransferErrorKind(enum.Enum):
    ALREADY_EXISTS = "the target file already exists"
    """The target, or one of its SQLite sidecars, exists."""
    RECOVERY = "recovery package error"
    """The detail is the :class:`RecoveryError`."""
    STORAGE = "vault storage error"
    """The detail is the :class:`StorageError`."""
    VAULT = "vault error"
    """The detail is the :class:`VaultError`."""
    IO = "file system error"
    """The detail is the :class:`IoKind`. A written package that did not read
    back as its snapshot is reported as ``INVALID_DATA``."""
    NOT_A_WORK_DIR = "the path is not a LorexisVault working directory with known contents"
    """Nothing was removed."""


class TransferError(KindError[TransferErrorKind]):
    """An export, verification, or restore failed."""


@contextmanager
def translated() -> Iterator[None]:
    """Report failures of the lower layers and of the file system."""
    try:
        yield
    except RecoveryError as error:
        raise TransferError(TransferErrorKind.RECOVERY, error) from None
    except StorageError as error:
        raise TransferError(TransferErrorKind.STORAGE, error) from None
    except VaultError as error:
        raise TransferError(TransferErrorKind.VAULT, error) from None
    except FileExistsError:
        raise TransferError(TransferErrorKind.ALREADY_EXISTS) from None
    except OSError as error:
        raise TransferError(TransferErrorKind.IO, io_kind(error)) from None


@contextmanager
def target_translated() -> Iterator[None]:
    """Report failures of the shared publishing code about the target itself."""
    try:
        yield
    except StorageError as error:
        if error.kind is StorageErrorKind.ALREADY_EXISTS:
            raise TransferError(TransferErrorKind.ALREADY_EXISTS) from None
        if error.kind is StorageErrorKind.IO:
            raise TransferError(TransferErrorKind.IO, error.detail) from None
        raise


def invalid_data() -> TransferError:
    return TransferError(TransferErrorKind.IO, IoKind.INVALID_DATA)
