"""A vault to export, and a child process that dies during a transfer.

Run as ``python -m tests.integration.recovery STAGE SOURCE TARGET``.
"""

import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from lorexisvault.core import KdfProfile, UnlockedVault
from lorexisvault.recovery import export_vault, restore_vault, transfer
from lorexisvault.storage import VaultStore
from lorexisvault.vault_format.v1 import RecordId

from .storage import load

VAULT = b"synthetic transfer vault passphrase"
RECOVERY = b"synthetic transfer recovery passphrase"
WRONG = b"synthetic wrong transfer passphrase"
MARKER = b"SYNTHETIC-PLAINTEXT-MARKER-7f3a"
PROFILE = KdfProfile.V1_MINIMUM
CONTENTS = [(MARKER + b" record %d " % index).ljust(40 * 1024, b"x") for index in range(6)]
"""Large enough that the snapshot spans several 64 KiB chunks."""


def source_vault(path: Path) -> None:
    staged = UnlockedVault.create(VAULT, PROFILE)
    for contents in CONTENTS:
        _, staged = staged.session.insert_record(staged.snapshot, contents)
    VaultStore.create(path, staged.snapshot).close()


def read_every(path: Path, passphrase: bytes = VAULT) -> tuple[list[bytes], set[RecordId]]:
    """Every record's contents, sorted, and the record identifiers."""
    snapshot = load(path)
    session = UnlockedVault.unlock(snapshot, passphrase)
    session.verify_all(snapshot)
    contents = [bytes(plain.expose_secret()) for _, plain in session.read_all(snapshot)]
    return sorted(contents), set(session.record_ids)


def die(*_: object) -> None:
    os._exit(3)


class _DyingWriter:
    def __init__(self, output: Any) -> None:
        self._output = output

    def write(self, data: bytes) -> None:
        self._output.write(data)
        if len(data) > 1024:
            self._output.flush()
            die()


def _then_die(function: Callable[..., object]) -> Callable[..., None]:
    def run(*arguments: object) -> None:
        function(*arguments)
        die()

    return run


def _arm(stage: str) -> None:
    """Make the process die when it reaches ``stage``."""
    module: Any = transfer
    encrypt, decrypt = module.encrypt_package, module.decrypt_package
    match stage:
        case "export-workdir":
            module.VaultStore.open = die
        case "export-snapshot":
            module._authenticate = die
        case "export-encrypting":
            module.encrypt_package = lambda key, source, output: encrypt(
                key, source, _DyingWriter(output)
            )
        case "export-before-publish":
            module._publish = die
        case "restore-workdir":
            module._open_package = die
        case "restore-decrypting":
            module.decrypt_package = lambda *most: decrypt(*most[:-1], _DyingWriter(most[-1]))
        case "restore-staged":
            module._check_restored = die
        case "export-published" | "restore-published":
            module._publish = _then_die(module._publish)
        case _:
            raise ValueError(stage)


def main(stage: str, source: Path, target: Path) -> None:
    _arm(stage)
    if stage.startswith("export"):
        export_vault(source, VAULT, RECOVERY, target)
    else:
        restore_vault(source, RECOVERY, VAULT, target, PROFILE)


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
