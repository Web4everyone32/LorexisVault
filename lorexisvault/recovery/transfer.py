"""Encrypted export, verification, and restore of whole vault files.

Every intermediate file lives in a private working directory; see
:mod:`lorexisvault.recovery.workdir`. Restore reads a package on read-only
media, while verification needs a writable package directory. Packages and
vaults are published without replacing a file, and a restored vault only after
it was reopened, unlocked, and fully authenticated.

**Why restore re-keys.** A restored vault receives a fresh vault identifier,
key, generation, record identifiers, and passphrase slot. A package is a
point-in-time copy that may be old. Re-keying ensures that a restored copy can
never continue, overwrite, or impersonate the identity and key lineage of the
live vault it came from, and that two restores of one package never share key
state. It does not provide rollback protection: a valid old package still
restores its old records, and nothing here can tell whether a newer one exists.
"""

import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from lorexisvault.core import KdfProfile, UnlockedVault, VaultError, VaultErrorKind
from lorexisvault.storage import VaultStore
from lorexisvault.storage.files import create_owner_only, publish_new, refuse_existing
from lorexisvault.utilities.errors import IoKind
from lorexisvault.vault_format import MAX_RECOVERY_HEADER_BYTES, FormatError
from lorexisvault.vault_format.v1 import VaultId, VaultSnapshot, validate_argon2id

from .errors import (
    TransferError,
    TransferErrorKind,
    invalid_data,
    target_translated,
    translated,
)
from .package import (
    RecoveryError,
    RecoveryErrorKind,
    Writer,
    decrypt_package,
    encrypt_package,
    valid_passphrase,
)
from .workdir import WorkDir

type Passphrase = bytes | bytearray


@dataclass(frozen=True, slots=True)
class PackageSummary:
    """Public facts about an authenticated vault and its package."""

    vault_id: VaultId
    generation: int
    records: int
    package_len: int
    """The length of the recovery package in bytes."""


@translated()
def export_vault(
    vault: Path, vault_passphrase: Passphrase, recovery_passphrase: Passphrase, package: Path
) -> PackageSummary:
    """Export a vault as a recovery package.

    A consistent snapshot is unlocked and every record authenticated, so a
    package is never written from a vault the caller cannot open. The snapshot
    is encrypted, flushed, decrypted again, compared byte for byte, and then
    published without replacing any file.
    """
    with target_translated():
        refuse_existing(package)
    _check_passphrases(recovery_passphrase, vault_passphrase)
    with WorkDir(package) as work:
        copy, staged = work.file("snapshot.sqlite"), work.file("package.age")
        with VaultStore.open(vault) as source:
            source.backup_to(copy)
        snapshot, session = _authenticate(copy, vault_passphrase)
        session.lock()
        with copy.open("rb") as plain, create_owner_only(staged) as output:
            encrypt_package(recovery_passphrase, plain, output)
            _flush(output)
        length = _check_package_matches(staged, recovery_passphrase, copy)
        _publish(staged, package)
    return _summary(snapshot, length)


@translated()
def verify_package(
    package: Path, recovery_passphrase: Passphrase, vault_passphrase: Passphrase
) -> PackageSummary:
    """Authenticate a package and the vault inside it. Nothing is modified."""
    _check_passphrases(recovery_passphrase, vault_passphrase)
    with WorkDir(package) as work:
        snapshot, session, length = _open_package(
            package, recovery_passphrase, vault_passphrase, work
        )
        session.lock()
    return _summary(snapshot, length)


@translated()
def restore_vault(
    package: Path,
    recovery_passphrase: Passphrase,
    vault_passphrase: Passphrase,
    destination: Path,
    profile: KdfProfile,
) -> PackageSummary:
    """Restore a package as a new, separate vault.

    The package is authenticated as in :func:`verify_package`, but staged next
    to ``destination``, so its own directory is only read. The records are
    re-encrypted into a new vault, whose slot derives from the same vault
    passphrase with ``profile``. See the module documentation for why. Returns
    the summary of the new vault with the length of the package.
    """
    with target_translated():
        refuse_existing(destination)
    # Reject an invalid profile before the scrypt and Argon2id work.
    try:
        validate_argon2id(profile.memory_kib, profile.passes, profile.lanes)
    except FormatError as error:
        raise VaultError(VaultErrorKind.FORMAT, error) from None
    _check_passphrases(recovery_passphrase, vault_passphrase)
    with WorkDir(destination) as work:
        opened, session, length = _open_package(
            package, recovery_passphrase, vault_passphrase, work
        )
        staged = session.rekey_into_new_vault(opened, vault_passphrase, profile)
        session.lock()
        staged.session.lock()
        vault = work.file("vault.lvault")
        VaultStore.create(vault, staged.snapshot).close()
        snapshot = _check_restored(vault, vault_passphrase)
        _publish(vault, destination)
    return _summary(snapshot, length)


def _summary(snapshot: VaultSnapshot, length: int) -> PackageSummary:
    header = snapshot.header
    return PackageSummary(header.vault_id, header.active_generation, len(snapshot.records), length)


def _check_passphrases(recovery: Passphrase, vault: Passphrase) -> None:
    """Check both before any file is touched."""
    if not valid_passphrase(recovery):
        raise RecoveryError(RecoveryErrorKind.INVALID_PASSPHRASE)
    if not valid_passphrase(vault):
        raise VaultError(VaultErrorKind.INVALID_PASSPHRASE)


def _authenticate(
    path: Path,
    passphrase: Passphrase,
    opener: Callable[[Path], VaultStore] = VaultStore.open_untrusted_snapshot,
) -> tuple[VaultSnapshot, UnlockedVault]:
    """Open a staged vault, unlock it, and authenticate every record."""
    with opener(path) as store:
        snapshot = store.load()
    session = UnlockedVault.unlock(snapshot, passphrase)
    session.verify_all(snapshot)
    return snapshot, session


def _check_restored(path: Path, passphrase: Passphrase) -> VaultSnapshot:
    snapshot, session = _authenticate(path, passphrase, VaultStore.open)
    session.lock()
    return snapshot


def _open_package(
    package: Path, recovery: Passphrase, vault: Passphrase, work: WorkDir
) -> tuple[VaultSnapshot, UnlockedVault, int]:
    """Decrypt a package into ``work`` and authenticate its vault."""
    staging = work.file("snapshot.sqlite")
    with package.open("rb") as source, create_owner_only(staging) as output:
        length = _decrypt_from(source, recovery, output)
        _flush(output)
    snapshot, session = _authenticate(staging, vault)
    staging.unlink()
    return snapshot, session, length


def _decrypt_from(package: BinaryIO, recovery: Passphrase, output: Writer) -> int:
    """Take the prefix, length, and payload from this one handle."""
    status = os.fstat(package.fileno())
    if not stat.S_ISREG(status.st_mode):
        raise TransferError(TransferErrorKind.IO, IoKind.INVALID_INPUT)
    prefix = package.read(MAX_RECOVERY_HEADER_BYTES)
    package.seek(0)
    decrypt_package(recovery, prefix, status.st_size, package, output)
    return status.st_size


def _check_package_matches(package: Path, recovery: Passphrase, snapshot: Path) -> int:
    """Decrypt the unpublished package and require it to equal the snapshot."""
    with package.open("rb") as source, snapshot.open("rb") as expected:
        length = _decrypt_from(source, recovery, CompareWriter(expected))
        if expected.read(1):
            raise invalid_data()
    return length


class CompareWriter:
    """Compares everything written with the bytes of a file, storing none."""

    def __init__(self, expected: BinaryIO) -> None:
        self._expected = expected

    def write(self, data: bytes) -> None:
        if self._expected.read(len(data)) != data:
            raise invalid_data()


def _flush(file: BinaryIO) -> None:
    file.flush()
    os.fsync(file.fileno())


def _publish(staged: Path, target: Path) -> None:
    """Publish without replacing an existing file.

    File systems without links report many different failures. The copy creates
    the target exclusively and reads it back, so it is safe after any of them
    except an existing target.
    """
    with target_translated():
        refuse_existing(target)
        publish_new(staged, target, may_copy)


def may_copy(error: OSError, _target: Path) -> bool:
    return not isinstance(error, FileExistsError)
