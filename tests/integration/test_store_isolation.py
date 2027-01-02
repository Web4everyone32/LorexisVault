"""Rows are bound to their vault, and records to their keys.

Storage checks structure only, so a doctored row set commits and loads; the
vault core must then refuse it. Both vaults use the same passphrase, so a
rejection shows that rows are bound to their vault, not merely that a wrong
passphrase fails.
"""

from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from lorexisvault.core import UnlockedVault, VaultErrorKind
from lorexisvault.core.vault import open_object, seal_object
from lorexisvault.crypto import CryptoErrorKind, SecretKey
from lorexisvault.storage import StorageErrorKind, VaultStore
from lorexisvault.vault_format import v1
from lorexisvault.vault_format.v1 import RecordId, RecordRow, VaultSnapshot
from tests.helpers import fails

from .storage import PASSPHRASE, contents, fixture

INTEGRITY = VaultErrorKind.INTEGRITY_FAILURE


@pytest.fixture
def store(tmp_path: Path) -> Iterator[VaultStore]:
    with VaultStore.create(tmp_path / "b.lvault", fixture("b").snapshot) as store:
        yield store


def row_of(snapshot: VaultSnapshot, record: RecordId) -> RecordRow:
    return next(row for row in snapshot.records if row.record_id == record)


def with_rows(
    snapshot: VaultSnapshot, without: RecordId | None, *added: RecordRow
) -> VaultSnapshot:
    kept = tuple(row for row in snapshot.records if row.record_id != without)
    return replace(snapshot, records=kept + added)


def refuses(store: VaultStore, doctored: VaultSnapshot, kind: VaultErrorKind) -> None:
    """Commit ``doctored``, require that it does not unlock, and restore."""
    base = store.load()
    store.commit(base, doctored)
    loaded = store.load()
    with fails(kind):
        UnlockedVault.unlock(loaded, PASSPHRASE)
    store.commit(loaded, base)
    UnlockedVault.unlock(store.load(), PASSPHRASE).verify_all(store.load())


def test_record_rows_from_another_vault_are_rejected(store: VaultStore) -> None:
    a, b = fixture(), fixture("b")
    assert a.snapshot.header.vault_id != b.snapshot.header.vault_id
    base = store.load()
    foreign = row_of(a.snapshot, a.first)
    added = with_rows(base, None, foreign)
    refuses(store, added, INTEGRITY)
    renamed = replace(row_of(base, b.first), envelope=foreign.envelope)
    refuses(store, with_rows(base, b.first, renamed), INTEGRITY)
    refuses(store, with_rows(base, b.first, foreign), INTEGRITY)

    # An unlocked session of B refuses to read from a doctored set.
    store.commit(base, added)
    loaded = store.load()
    with fails(VaultErrorKind.CONFLICT):
        b.session.read_record(loaded, a.first)
    with fails(VaultErrorKind.CONFLICT):
        b.session.verify_all(loaded)


def test_slot_or_manifest_from_another_vault_does_not_unlock(store: VaultStore) -> None:
    a = fixture().snapshot
    base = store.load()
    # A's slot unwraps A's key with the shared passphrase, but B's manifest is
    # sealed under B's key and bound to B's slot.
    slot = replace(base, slot=a.slot)
    refuses(store, slot, VaultErrorKind.UNLOCK_FAILED)
    # A's manifest is bound to A's vault identifier, which storage will not
    # let a commit change.
    header = replace(base.header, sealed_manifest=a.header.sealed_manifest)
    refuses(store, VaultSnapshot(header, a.slot, a.records), VaultErrorKind.UNLOCK_FAILED)
    with fails(StorageErrorKind.CONFLICT):
        store.commit(base, replace(base, header=replace(base.header, vault_id=a.header.vault_id)))
    assert store.load() == base


def test_stored_records_have_distinct_content_keys(tmp_path: Path) -> None:
    """AES key wrap is deterministic, so under one vault key different wrapped
    keys mean different content keys."""
    vault = fixture()
    _, one = vault.session.insert_record(vault.snapshot, contents("same"))
    same, two = one.session.insert_record(one.snapshot, contents("same"))
    with VaultStore.create(tmp_path / "v.lvault", two.snapshot) as store:
        loaded = store.load()
    objects = [v1.decode_object(row.envelope) for row in loaded.records]
    wrapped = {item.wrapped_content_key for item in objects}
    assert len(wrapped) == len({item.iv for item in objects}) == 4

    # Rewriting a record with unchanged contents uses a new content key.
    session = UnlockedVault.unlock(loaded, PASSPHRASE)
    after = row_of(session.put_record(loaded, same, contents("same")).snapshot, same)
    assert v1.decode_object(after.envelope).wrapped_content_key not in wrapped


def test_swapped_recipient_blocks_are_rejected(store: VaultStore) -> None:
    b = fixture("b")
    base = store.load()
    first, second = row_of(base, b.first), row_of(base, b.second)
    swapped = replace(
        v1.decode_object(first.envelope),
        wrapped_content_key=v1.decode_object(second.envelope).wrapped_content_key,
    )
    store.commit(base, with_rows(base, b.first, replace(first, envelope=v1.encode_object(swapped))))
    loaded = store.load()
    # The manifest digest catches the change before any decryption.
    with fails(INTEGRITY):
        UnlockedVault.unlock(loaded, PASSPHRASE)
    with fails(VaultErrorKind.CONFLICT):
        b.session.read_record(loaded, b.first)


def test_content_authentication_rejects_another_records_key() -> None:
    """Below the manifest, the swapped block unwraps to a valid but different
    content key, which fails the AES-GCM tag."""
    key = SecretKey.generate()
    vault_id = v1.vault_id(b"\x11" * 16)
    contexts = [
        v1.record_context(vault_id, 1, v1.record_id(bytes([value]) * 16)) for value in (0x21, 0x22)
    ]
    sealed = [seal_object(key, context, b"synthetic identical contents") for context in contexts]
    for context, data in zip(contexts, sealed, strict=True):
        with open_object(key, context, data) as plaintext:
            assert plaintext.expose_secret() == b"synthetic identical contents"
    swapped = replace(
        v1.decode_object(sealed[0]),
        wrapped_content_key=v1.decode_object(sealed[1]).wrapped_content_key,
    )
    # The whole second object is also bound to its own record context.
    for data in (v1.encode_object(swapped), sealed[1]):
        with fails(CryptoErrorKind.AUTHENTICATION_FAILED):
            open_object(key, contexts[0], data)
