"""Shared synthetic fixtures for the storage tests."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing
from functools import cache
from pathlib import Path

from lorexisvault.core import KdfProfile, UnlockedVault
from lorexisvault.storage import VaultStore
from lorexisvault.vault_format.v1 import RecordId, RecordRow, VaultSnapshot

PASSPHRASE = b"synthetic storage passphrase 4c1e"
NEW_PASSPHRASE = b"synthetic replacement passphrase 9b2d"
MARKER = b"SYNTHETIC-PLAINTEXT-MARKER-7f3a"
PROFILE = KdfProfile.V1_MINIMUM


class Fixture:
    """A synthetic vault with two records that contain the marker."""

    def __init__(self) -> None:
        empty = UnlockedVault.create(PASSPHRASE, PROFILE)
        self.first, one = empty.session.insert_record(empty.snapshot, contents("alpha"))
        self.second, two = one.session.insert_record(one.snapshot, contents("beta"))
        self.snapshot = two.snapshot
        self.session = two.session


def contents(label: str) -> bytes:
    return MARKER + b" " + label.encode()


@cache
def fixture(name: str = "a") -> Fixture:
    """Different names are different vaults under the same passphrase."""
    del name
    return Fixture()


def files(directory: Path) -> list[str]:
    return sorted(entry.name for entry in directory.iterdir())


def ordered(snapshot: VaultSnapshot) -> list[RecordRow]:
    return sorted(snapshot.records, key=lambda row: row.record_id)


def load(path: Path) -> VaultSnapshot:
    with VaultStore.open(path) as store:
        return store.load()


def read(session: UnlockedVault, snapshot: VaultSnapshot, record: RecordId) -> bytes:
    with session.read_record(snapshot, record) as plaintext:
        return bytes(plaintext.expose_secret())


def execute(path: Path, script: str) -> None:
    """Run SQL as some other program would."""
    with closing(sqlite3.connect(path, isolation_level=None)) as conn:
        conn.executescript(script)


def held_lock(path: Path) -> Iterator[None]:
    """Hold the write lock on a database from another connection."""
    with closing(sqlite3.connect(path, isolation_level=None)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        yield
        conn.execute("ROLLBACK")
