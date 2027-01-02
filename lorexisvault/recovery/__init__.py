"""Encrypted recovery packages: age v1 files that wrap one vault snapshot."""

from .errors import TransferError, TransferErrorKind
from .package import RecoveryError, RecoveryErrorKind, decrypt_package, encrypt_package
from .transfer import PackageSummary, export_vault, restore_vault, verify_package
from .workdir import find_work_dirs, remove_work_dir

__all__ = [
    "PackageSummary",
    "RecoveryError",
    "RecoveryErrorKind",
    "TransferError",
    "TransferErrorKind",
    "decrypt_package",
    "encrypt_package",
    "export_vault",
    "find_work_dirs",
    "remove_work_dir",
    "restore_vault",
    "verify_package",
]
