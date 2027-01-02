"""The mapping from library failures to the codes an interface shows."""

from typing import Any

import pytest

from lorexisvault.application.errors import AppError, ErrorCode, from_library
from lorexisvault.core import VaultError, VaultErrorKind
from lorexisvault.crypto import CryptoError, CryptoErrorKind
from lorexisvault.generator.password import PasswordError, PasswordErrorKind
from lorexisvault.recovery import (
    RecoveryError,
    RecoveryErrorKind,
    TransferError,
    TransferErrorKind,
)
from lorexisvault.storage import StorageError, StorageErrorKind
from lorexisvault.utilities.errors import IoKind, KindError
from lorexisvault.vault_format import FormatError, FormatErrorKind


def storage(kind: StorageErrorKind, detail: object = None) -> StorageError:
    return StorageError(kind, detail)


def transfer(kind: TransferErrorKind, detail: object = None) -> TransferError:
    return TransferError(kind, detail)


MALFORMED = FormatError(FormatErrorKind.MALFORMED)
OTHER_VERSION = FormatError(FormatErrorKind.UNSUPPORTED_VERSION)


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (MALFORMED, ErrorCode.DAMAGED),
        (FormatError(FormatErrorKind.TRUNCATED), ErrorCode.UNSUPPORTED_FILE),
        (FormatError(FormatErrorKind.WRONG_FORMAT), ErrorCode.UNSUPPORTED_FILE),
        (OTHER_VERSION, ErrorCode.UNSUPPORTED_FILE),
        (FormatError(FormatErrorKind.UNSUPPORTED_ALGORITHM), ErrorCode.UNSUPPORTED_FILE),
        (VaultError(VaultErrorKind.UNLOCK_FAILED), ErrorCode.WRONG_PASSPHRASE),
        (VaultError(VaultErrorKind.INVALID_PASSPHRASE), ErrorCode.WRONG_PASSPHRASE),
        (VaultError(VaultErrorKind.INTEGRITY_FAILURE), ErrorCode.DAMAGED),
        (VaultError(VaultErrorKind.CONFLICT), ErrorCode.CONFLICT),
        (VaultError(VaultErrorKind.RECORD_NOT_FOUND), ErrorCode.NOT_FOUND),
        (VaultError(VaultErrorKind.FORMAT, MALFORMED), ErrorCode.DAMAGED),
        (VaultError(VaultErrorKind.TOO_MANY_RECORDS), ErrorCode.INTERNAL),
        (
            VaultError(VaultErrorKind.CRYPTO, CryptoError(CryptoErrorKind.RANDOMNESS_UNAVAILABLE)),
            ErrorCode.INTERNAL,
        ),
        (CryptoError(CryptoErrorKind.ENCRYPTION_FAILED), ErrorCode.INTERNAL),
        (storage(StorageErrorKind.ALREADY_EXISTS), ErrorCode.ALREADY_EXISTS),
        (storage(StorageErrorKind.WRONG_FORMAT), ErrorCode.UNSUPPORTED_FILE),
        (storage(StorageErrorKind.UNSUPPORTED_VERSION), ErrorCode.UNSUPPORTED_FILE),
        (storage(StorageErrorKind.INVALID_SCHEMA), ErrorCode.UNSUPPORTED_FILE),
        (storage(StorageErrorKind.UNEXPECTED_SIDECAR), ErrorCode.UNSUPPORTED_FILE),
        (storage(StorageErrorKind.CONFLICT), ErrorCode.CONFLICT),
        (storage(StorageErrorKind.BUSY), ErrorCode.BUSY),
        (storage(StorageErrorKind.FORMAT, MALFORMED), ErrorCode.DAMAGED),
        (storage(StorageErrorKind.FORMAT, OTHER_VERSION), ErrorCode.UNSUPPORTED_FILE),
        (storage(StorageErrorKind.SQLITE, 11), ErrorCode.DAMAGED),
        (storage(StorageErrorKind.SQLITE, 11 | 2 << 8), ErrorCode.DAMAGED),
        (storage(StorageErrorKind.SQLITE, 10), ErrorCode.IO),
        (storage(StorageErrorKind.NOT_FOUND), ErrorCode.IO),
        (storage(StorageErrorKind.IO, IoKind.STORAGE_FULL), ErrorCode.IO),
        (storage(StorageErrorKind.TOO_LARGE), ErrorCode.IO),
        (RecoveryError(RecoveryErrorKind.DECRYPTION_FAILED), ErrorCode.WRONG_RECOVERY_PASSPHRASE),
        (RecoveryError(RecoveryErrorKind.INVALID_PASSPHRASE), ErrorCode.WRONG_RECOVERY_PASSPHRASE),
        (RecoveryError(RecoveryErrorKind.FORMAT), ErrorCode.UNSUPPORTED_FILE),
        (RecoveryError(RecoveryErrorKind.TOO_LARGE), ErrorCode.UNSUPPORTED_FILE),
        (RecoveryError(RecoveryErrorKind.IO, IoKind.NOT_FOUND), ErrorCode.IO),
        (transfer(TransferErrorKind.ALREADY_EXISTS), ErrorCode.ALREADY_EXISTS),
        (transfer(TransferErrorKind.IO, IoKind.NOT_FOUND), ErrorCode.IO),
        (
            transfer(TransferErrorKind.VAULT, VaultError(VaultErrorKind.UNLOCK_FAILED)),
            ErrorCode.WRONG_PASSPHRASE,
        ),
        (
            transfer(TransferErrorKind.STORAGE, storage(StorageErrorKind.FORMAT, OTHER_VERSION)),
            ErrorCode.UNSUPPORTED_FILE,
        ),
        (transfer(TransferErrorKind.NOT_A_WORK_DIR), ErrorCode.INTERNAL),
    ],
)
def test_library_failures_have_a_code(error: KindError[Any], code: ErrorCode) -> None:
    assert from_library(error) == AppError(code)


@pytest.mark.parametrize(
    ("error", "field"),
    [
        (storage(StorageErrorKind.RESERVED_NAME), "destination"),
        (PasswordError(PasswordErrorKind.INVALID_LENGTH), "length"),
        (PasswordError(PasswordErrorKind.NO_CLASSES), "classes"),
    ],
)
def test_invalid_input_is_named(error: KindError[Any], field: str) -> None:
    assert from_library(error) == AppError(ErrorCode.INVALID_INPUT, field)


def test_every_library_failure_maps_without_raising() -> None:
    for make, kinds in (
        (FormatError, FormatErrorKind),
        (CryptoError, CryptoErrorKind),
        (VaultError, VaultErrorKind),
        (StorageError, StorageErrorKind),
        (RecoveryError, RecoveryErrorKind),
        (TransferError, TransferErrorKind),
        (PasswordError, PasswordErrorKind),
    ):
        build: Any = make
        for kind in kinds:
            assert isinstance(from_library(build(kind)), AppError)
