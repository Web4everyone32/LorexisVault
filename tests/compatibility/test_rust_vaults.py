"""Vaults written by the Rust version open unchanged, with every record."""

import shutil
from pathlib import Path

import pytest

from lorexisvault.core import UnlockedVault, VaultErrorKind
from lorexisvault.entries import Entry
from lorexisvault.storage import VaultStore
from lorexisvault.vault_format.v1 import VaultSnapshot
from tests.helpers import RUST, fails, rust_manifest

MANIFEST = rust_manifest()
VAULT = MANIFEST["vault_passphrase"].encode()
CHANGED = MANIFEST["changed_passphrase"].encode()
MINIMUM = b"public synthetic rust vault passphrase"


def open_copy(name: str, tmp_path: Path, passphrase: bytes) -> tuple[VaultSnapshot, list[Entry]]:
    path = tmp_path / name
    shutil.copyfile(RUST / name, path)
    before = path.read_bytes()
    with VaultStore.open(path) as store:
        snapshot = store.load()
    assert path.read_bytes() == before, "opening a vault changes nothing"
    session = UnlockedVault.unlock(snapshot, passphrase)
    session.verify_all(snapshot)
    entries = []
    for record in session.record_ids:
        with session.read_record(snapshot, record) as contents:
            entries.append(Entry.decode(contents.expose_secret()))
    return snapshot, sorted(entries, key=lambda entry: entry.title)


@pytest.mark.parametrize(
    ("name", "passphrase", "generation"),
    [
        ("rust-cli.sqlite", VAULT, 1),
        ("rust-cli-backup.sqlite", VAULT, 1),
        ("rust-cli-rotated-changed.sqlite", CHANGED, 2),
    ],
)
def test_vaults_from_the_command_line_tool(
    tmp_path: Path, name: str, passphrase: bytes, generation: int
) -> None:
    snapshot, entries = open_copy(name, tmp_path, passphrase)
    assert snapshot.header.active_generation == generation
    assert [entry.title for entry in entries] == ["Bank", "Mail account", "Old thing"]
    bank, mail, _ = entries
    assert mail.password == "second-secret"
    assert [item.password for item in mail.password_history] == ["first-secret"]
    assert (mail.category, mail.notes) == ("Personal", "some notes é")
    account, pin = mail.custom_field("Account"), bank.custom_field("PIN")
    assert account is not None
    assert pin is not None
    assert (account.value, pin.value) == ("field-text", "field-hidden")
    with fails(VaultErrorKind.UNLOCK_FAILED):
        UnlockedVault.unlock(snapshot, passphrase + b"x")


def test_every_entry_field_and_the_first_record_version(tmp_path: Path) -> None:
    _, entries = open_copy("rust-minimum.sqlite", tmp_path, MINIMUM)
    binned, full, legacy = entries
    assert (binned.title, binned.trashed_at) == ("Binned", 1_700_000_200)
    assert (legacy.title, legacy.created, legacy.modified) == ("Legacy", 5, 5)
    assert full.title == "Example account é"
    assert full.username == "synthetic-user@example.test"
    assert [(item.password, item.replaced_at) for item in full.password_history] == [
        ("synthetic-old-1", 1_700_000_050),
        ("synthetic-old-2", 1_700_000_060),
    ]
    assert full.favorite
    assert list(full.tags) == ["email", "work"]
    assert bytes(full.encode()) == (RUST / "rust-entry-v2.bin").read_bytes()
