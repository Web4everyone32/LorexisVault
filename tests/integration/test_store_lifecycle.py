"""Persistent create, reopen, key lifecycle, backup, and plaintext checks."""

from dataclasses import replace
from pathlib import Path

import pytest

from lorexisvault.core import UnlockedVault, VaultErrorKind
from lorexisvault.storage import StorageError, StorageErrorKind, VaultStore
from lorexisvault.vault_format import FormatError, FormatErrorKind, preflight_snapshot, v1
from lorexisvault.vault_format.v1 import RecordRow
from tests.helpers import fails

from .storage import (
    MARKER,
    NEW_PASSPHRASE,
    PASSPHRASE,
    PROFILE,
    contents,
    files,
    fixture,
    load,
    ordered,
    read,
)

FORMAT = StorageErrorKind.FORMAT
EXISTS = StorageErrorKind.ALREADY_EXISTS


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "vault.lvault"


def invalid(kind: FormatErrorKind) -> FormatError:
    return FormatError(kind)


def test_create_reopen_load_and_unlock(path: Path) -> None:
    vault = fixture()
    with VaultStore.create(path, vault.snapshot) as created:
        assert created.path == path
        assert "records" not in repr(created)
    assert files(path.parent) == ["vault.lvault"]
    loaded = load(path)
    assert loaded.header == vault.snapshot.header
    assert loaded.slot == vault.snapshot.slot
    assert list(loaded.records) == ordered(vault.snapshot)
    session = UnlockedVault.unlock(loaded, PASSPHRASE)
    assert read(session, loaded, vault.first) == contents("alpha")
    assert read(session, loaded, vault.second) == contents("beta")
    session.verify_all(loaded)


@pytest.mark.parametrize(
    "name", ["a#b.lvault", "a%20b.lvault", "a&mode=memory.lvault", "é 保.lvault"]
)
def test_path_characters_are_never_read_as_options(tmp_path: Path, name: str) -> None:
    VaultStore.create(tmp_path / name, fixture().snapshot).close()
    assert files(tmp_path) == [name]
    assert list(load(tmp_path / name).records) == ordered(fixture().snapshot)


def test_create_and_backup_refuse_existing_paths(path: Path) -> None:
    snapshot = fixture().snapshot
    with VaultStore.create(path, snapshot) as store:
        original = path.read_bytes()
        with fails(EXISTS):
            VaultStore.create(path, snapshot)
        assert path.read_bytes() == original

        occupied = path.with_name("occupied.lvault")
        occupied.write_bytes(b"synthetic unrelated file")
        # A stray journal next to a new path could be applied to the new file.
        stray = path.with_name("stray.lvault")
        path.with_name("stray.lvault-journal").write_bytes(b"synthetic journal")
        for target in (occupied, stray):
            with fails(EXISTS):
                VaultStore.create(target, snapshot)
            with fails(EXISTS):
                store.backup_to(target)
        assert occupied.read_bytes() == b"synthetic unrelated file"
        assert not stray.exists()

        broken = replace(snapshot, header=replace(snapshot.header, sealed_manifest=b""))
        with fails(FORMAT, invalid(FormatErrorKind.TRUNCATED)):
            VaultStore.create(path.with_name("invalid.lvault"), broken)
    assert files(path.parent) == ["occupied.lvault", "stray.lvault-journal", "vault.lvault"]


def test_open_reports_missing_files(path: Path) -> None:
    with fails(StorageErrorKind.NOT_FOUND):
        VaultStore.open(path)
    with fails(StorageErrorKind.NOT_FOUND):
        VaultStore.open_untrusted_snapshot(path)
    assert files(path.parent) == []


def test_passphrase_change_persists(path: Path) -> None:
    vault = fixture()
    with VaultStore.create(path, vault.snapshot) as store:
        base = store.load()
        staged = vault.session.change_passphrase(base, PASSPHRASE, NEW_PASSPHRASE, PROFILE)
        store.commit(base, staged.snapshot)
    reopened = load(path)
    assert reopened.slot != base.slot
    with fails(VaultErrorKind.UNLOCK_FAILED):
        UnlockedVault.unlock(reopened, PASSPHRASE)
    session = UnlockedVault.unlock(reopened, NEW_PASSPHRASE)
    assert session.generation == 1
    assert read(session, reopened, vault.first) == contents("alpha")


def test_rotation_persists(path: Path) -> None:
    vault = fixture()
    with VaultStore.create(path, vault.snapshot) as store:
        base = store.load()
        staged = vault.session.rotate(base, PASSPHRASE)
        store.commit(base, staged.snapshot)
        # The superseded snapshot is no longer a valid base.
        with fails(StorageErrorKind.CONFLICT):
            store.commit(base, staged.snapshot)
    reopened = load(path)
    assert reopened.header.active_generation == 2
    assert {row.generation for row in reopened.records} == {2}
    session = UnlockedVault.unlock(reopened, PASSPHRASE)
    assert session.generation == 2
    assert read(session, reopened, vault.second) == contents("beta")
    session.verify_all(reopened)


def test_record_insert_update_and_removal_persist(path: Path) -> None:
    vault = fixture()
    with VaultStore.create(path, vault.snapshot) as store:
        base = store.load()
        session = UnlockedVault.unlock(base, PASSPHRASE)
        updated = session.put_record(base, vault.first, contents("alpha revised"))
        store.commit(base, updated.snapshot)
        base = store.load()
        removed = updated.session.remove_record(base, vault.second)
        store.commit(base, removed.snapshot)
        base = store.load()
        third, inserted = removed.session.insert_record(base, contents("gamma"))
        store.commit(base, inserted.snapshot)
    reopened = load(path)
    session = UnlockedVault.unlock(reopened, PASSPHRASE)
    assert len(reopened.records) == 2
    assert read(session, reopened, vault.first) == contents("alpha revised")
    assert read(session, reopened, third) == contents("gamma")
    with fails(VaultErrorKind.RECORD_NOT_FOUND):
        session.read_record(reopened, vault.second)


def test_commit_rejects_invalid_or_foreign_following_and_keeps_base(path: Path) -> None:
    with VaultStore.create(path, fixture().snapshot) as store:
        base = store.load()
        with fails(FORMAT, invalid(FormatErrorKind.INVALID_PARAMETERS)):
            store.commit(base, replace(base, slot=replace(base.slot, passes=0)))
        with fails(FORMAT, invalid(FormatErrorKind.INVALID_SNAPSHOT)):
            store.commit(base, replace(base, records=(*base.records, base.records[0])))
        foreign = replace(base.header, vault_id=v1.vault_id(b"\x5a" * 16))
        with fails(StorageErrorKind.CONFLICT):
            store.commit(base, replace(base, header=foreign))
        with fails(StorageErrorKind.CONFLICT):
            store.commit(replace(base, records=base.records[:-1]), base)
        # Record order in the base does not matter.
        store.commit(replace(base, records=base.records[::-1]), base)
        assert store.load() == base
    assert files(path.parent) == ["vault.lvault"]


def test_files_never_contain_plaintext_or_passphrases(path: Path) -> None:
    vault = fixture()
    with VaultStore.create(path, vault.snapshot) as store:
        base = store.load()
        updated = vault.session.put_record(base, vault.first, contents("alpha updated"))
        store.commit(base, updated.snapshot)
        base = store.load()
        changed = updated.session.change_passphrase(base, PASSPHRASE, NEW_PASSPHRASE, PROFILE)
        store.commit(base, changed.snapshot)
        store.backup_to(path.with_name("backup.lvault"))
    assert files(path.parent) == ["backup.lvault", "vault.lvault"]
    for file in path.parent.iterdir():
        data = file.read_bytes()
        assert data
        for secret in (MARKER, PASSPHRASE, NEW_PASSPHRASE, b"alpha updated"):
            assert secret not in data


def test_backup_is_a_standalone_snapshot(path: Path) -> None:
    backup = path.with_name("backup.lvault")
    with VaultStore.create(path, fixture().snapshot) as store:
        store.backup_to(backup)
        stored = store.load()
    assert files(path.parent) == ["backup.lvault", "vault.lvault"]
    data = backup.read_bytes()
    preflight_snapshot(data[:100], len(data))
    with VaultStore.open_untrusted_snapshot(backup) as copy:
        loaded = copy.load()
    assert loaded == stored
    UnlockedVault.unlock(loaded, PASSPHRASE).verify_all(loaded)

    # A journal next to a staged snapshot means it is not standalone.
    journal = path.with_name("backup.lvault-journal")
    journal.write_bytes(b"")
    with fails(FORMAT, invalid(FormatErrorKind.INVALID_SNAPSHOT)):
        VaultStore.open_untrusted_snapshot(backup)
    journal.unlink()
    path.with_name("backup.lvault-wal").write_bytes(b"")
    for opener in (VaultStore.open_untrusted_snapshot, VaultStore.open):
        with fails(StorageErrorKind.UNEXPECTED_SIDECAR):
            opener(backup)


def test_sidecar_named_destinations_are_refused(path: Path) -> None:
    """Such a file would be deleted or would block the vault when SQLite next
    opens it."""
    snapshot = fixture().snapshot
    with VaultStore.create(path, snapshot) as store:
        stored = store.load()
        for name in (
            "vault.lvault-journal",
            "vault.lvault-wal",
            "vault.lvault-shm",
            "copy-JOURNAL",
            "vault.lvault-journal.",
            "vault.lvault-journal ",
            "vault.lvault-journal. .",
            "vault.lvault-wal.",
            "stream:name",
        ):
            target = path.parent / name
            with fails(StorageErrorKind.RESERVED_NAME):
                store.backup_to(target)
            with fails(StorageErrorKind.RESERVED_NAME):
                VaultStore.create(target, snapshot)
    assert files(path.parent) == ["vault.lvault"]
    assert load(path) == stored


@pytest.mark.slow
def test_commits_past_the_file_limit_are_refused(path: Path) -> None:
    """Growing past the 1 GiB v1 limit leaves the stored vault unchanged."""
    with VaultStore.create(path, fixture().snapshot) as store:
        base = store.load()
        envelope = b"\xa5" * (16 * 1024 * 1024)
        rows = tuple(
            RecordRow(
                v1.record_id(b"\x51" * 12 + index.to_bytes(4, "big")),
                base.header.active_generation,
                envelope,
            )
            for index in range(1, 71)
        )
        with fails(StorageErrorKind.TOO_LARGE):
            store.commit(base, replace(base, records=base.records + rows))
        assert store.load() == base
    assert path.stat().st_size < 1024**3
    assert load(path) == base


def test_untrusted_snapshot_is_read_only(path: Path) -> None:
    VaultStore.create(path, fixture().snapshot).close()
    before = path.read_bytes()
    with VaultStore.open_untrusted_snapshot(path) as copy:
        base = copy.load()
        with pytest.raises(StorageError) as caught:
            copy.commit(base, replace(base, records=base.records[:-1]))
        assert caught.value.kind in (StorageErrorKind.SQLITE, StorageErrorKind.BUSY)
    assert path.read_bytes() == before
    assert files(path.parent) == ["vault.lvault"]
