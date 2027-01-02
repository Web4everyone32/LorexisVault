"""Stores that share one file, and processes that die while writing."""

import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from threading import Barrier

import pytest

from lorexisvault.core import UnlockedVault, VaultErrorKind
from lorexisvault.storage import StorageError, StorageErrorKind, VaultStore
from lorexisvault.vault_format.v1 import RecordId, VaultId, VaultSnapshot
from tests.helpers import fails

from .storage import (
    MARKER,
    NEW_PASSPHRASE,
    PASSPHRASE,
    Fixture,
    contents,
    files,
    fixture,
    held_lock,
    load,
    ordered,
    read,
)

locked = contextmanager(held_lock)


@pytest.fixture
def path(tmp_path: Path) -> Path:
    path = tmp_path / "vault.lvault"
    VaultStore.create(path, fixture().snapshot).close()
    return path


def die_while_writing(mode: str, path: Path) -> None:
    command = [sys.executable, "-m", "tests.integration.interrupted_writer", mode, str(path)]
    root = Path(__file__).parents[2]
    done = subprocess.run(command, cwd=root, capture_output=True, text=True, check=False)
    assert done.returncode == 3, done.stderr


def test_second_writer_from_the_same_base_conflicts(path: Path) -> None:
    vault = fixture()
    with VaultStore.open(path) as first, VaultStore.open(path) as second:
        base = first.load()
        assert second.load() == base
        a = vault.session.put_record(base, vault.first, contents("writer a")).snapshot
        b = vault.session.put_record(base, vault.first, contents("writer b")).snapshot
        first.commit(base, a)
        with fails(StorageErrorKind.CONFLICT):
            second.commit(base, b)
        stored = load(path)
        assert stored == first.load() == second.load()
    assert list(stored.records) == ordered(a)
    assert stored.header == a.header


def test_exactly_one_concurrent_writer_wins(path: Path) -> None:
    writers = 4
    vault = fixture()
    base = load(path)
    barrier = Barrier(writers)

    def write(writer: int) -> tuple[StorageErrorKind | None, VaultSnapshot]:
        following = vault.session.put_record(
            base, vault.second, contents(f"writer {writer}")
        ).snapshot
        with VaultStore.open(path) as store:
            barrier.wait()
            try:
                store.commit(base, following)
            except StorageError as error:
                return error.kind, following
        return None, following

    with ThreadPoolExecutor(writers) as pool:
        results = list(pool.map(write, range(writers)))
    winners = [following for kind, following in results if kind is None]
    assert len(winners) == 1, results
    assert {kind for kind, _ in results} == {None, StorageErrorKind.CONFLICT}
    stored = load(path)
    assert stored.header == winners[0].header
    assert list(stored.records) == ordered(winners[0])
    assert files(path.parent) == ["vault.lvault"]


def test_held_write_lock_reports_busy_and_keeps_base(path: Path) -> None:
    vault = fixture()
    with VaultStore.open(path) as store:
        base = store.load()
        following = vault.session.remove_record(base, vault.first).snapshot
        with locked(path):
            started = time.monotonic()
            with fails(StorageErrorKind.BUSY):
                store.commit(base, following)
            assert time.monotonic() - started >= 4
        assert store.load() == base
        store.commit(base, following)
        assert len(store.load().records) == 1


def test_stores_on_different_files_do_not_interfere(tmp_path: Path) -> None:
    inserts = 3

    def work(name: str) -> tuple[VaultId, set[RecordId]]:
        vault = Fixture()
        session = vault.session
        with VaultStore.create(tmp_path / name, vault.snapshot) as store:
            for step in range(inserts):
                base = store.load()
                _, staged = session.insert_record(base, contents(f"{name} step {step}"))
                store.commit(base, staged.snapshot)
                session = staged.session
        return session.vault_id, set(session.record_ids)

    names = ["a.lvault", "b.lvault"]
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(work, names))
    assert results[0][0] != results[1][0]
    assert not results[0][1] & results[1][1]
    for name, (vault_id, expected) in zip(names, results, strict=True):
        loaded = load(tmp_path / name)
        assert loaded.header.vault_id == vault_id
        assert len(loaded.records) == 2 + inserts
        session = UnlockedVault.unlock(loaded, PASSPHRASE)
        session.verify_all(loaded)
        assert set(session.record_ids) == expected


def test_a_held_lock_on_one_vault_does_not_block_another(path: Path) -> None:
    a, b = fixture(), fixture("b")
    with (
        VaultStore.create(path.with_name("b.lvault"), b.snapshot) as store_b,
        VaultStore.open(path) as store_a,
    ):
        base = store_b.load()
        with locked(path):
            started = time.monotonic()
            store_b.commit(base, b.session.remove_record(base, b.first).snapshot)
            assert time.monotonic() - started < 4
            a_base = store_a.load()
            with fails(StorageErrorKind.BUSY):
                store_a.commit(a_base, a.session.remove_record(a_base, a.first).snapshot)
        assert len(store_b.load().records) == 1
        assert store_a.load() == a_base


def test_interrupted_write_is_rolled_back(path: Path) -> None:
    vault = fixture()
    original, original_bytes = load(path), path.read_bytes()
    die_while_writing("raw", path)

    # The hot journal holds original pages of a vault whose records contain
    # the marker. Neither it nor the main file may expose plaintext.
    journal = path.with_name("vault.lvault-journal")
    for file in (journal, path):
        data = file.read_bytes()
        assert data
        assert MARKER not in data
        assert PASSPHRASE not in data
    assert path.read_bytes() != original_bytes, "changed pages reached the main file"

    # An interrupted snapshot is not standalone input.
    with pytest.raises(StorageError):
        VaultStore.open_untrusted_snapshot(path)
    with VaultStore.open(path) as store:
        recovered = store.load()
        assert recovered == original
        assert not journal.exists()
    session = UnlockedVault.unlock(recovered, PASSPHRASE)
    assert read(session, recovered, vault.first) == contents("alpha")
    session.verify_all(recovered)
    assert files(path.parent) == ["vault.lvault"]


@pytest.mark.parametrize("mode", ["rotate", "passphrase"])
def test_interrupted_rotation_and_passphrase_change_keep_the_base(path: Path, mode: str) -> None:
    vault = fixture()
    original = load(path)
    die_while_writing(mode, path)
    assert path.with_name("vault.lvault-journal").exists()
    recovered = load(path)
    assert recovered == original
    session = UnlockedVault.unlock(recovered, PASSPHRASE)
    session.verify_all(recovered)
    assert read(session, recovered, vault.second) == contents("beta")
    with fails(VaultErrorKind.UNLOCK_FAILED):
        UnlockedVault.unlock(recovered, NEW_PASSPHRASE)
    assert files(path.parent) == ["vault.lvault"]
