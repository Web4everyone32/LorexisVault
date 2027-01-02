"""Schema version checks and rejection of corrupt or foreign files."""

import sqlite3
from contextlib import closing
from importlib import resources
from pathlib import Path

import pytest

from lorexisvault.storage import StorageError, StorageErrorKind, VaultStore
from lorexisvault.storage.database import canonical_schema, open_connection, pragma
from lorexisvault.storage.errors import from_sqlite
from lorexisvault.storage.vault_store import _script
from lorexisvault.vault_format import FormatError, FormatErrorKind
from lorexisvault.vault_format.v1 import encode_generation
from tests.helpers import FIXTURES, fails

from .storage import execute, files, fixture, load, ordered

SCHEMA = resources.files("lorexisvault.vault_format").joinpath("schema/v1.sql").read_text("utf-8")
INVALID_SNAPSHOT = FormatError(FormatErrorKind.INVALID_SNAPSHOT)


def build(path: Path, change: str) -> None:
    """Build a database from the schema text and rows, then apply ``change``."""
    snapshot = fixture().snapshot
    header, slot = snapshot.header, snapshot.slot
    with closing(sqlite3.connect(path, isolation_level=None)) as conn:
        conn.executescript(SCHEMA)
        conn.execute(
            "INSERT INTO vault_header VALUES (1, ?, ?, ?)",
            (header.vault_id, encode_generation(header.active_generation), header.sealed_manifest),
        )
        conn.execute(
            "INSERT INTO passphrase_slot VALUES (1, ?, ?, ?, ?, ?)",
            (slot.salt, slot.memory_kib, slot.passes, slot.lanes, slot.wrapped_key),
        )
        for row in snapshot.records:
            conn.execute(
                "INSERT INTO vault_record VALUES (?, ?, ?)",
                (row.record_id, encode_generation(row.generation), row.envelope),
            )
        conn.executescript(change)


def test_canonical_schema_has_exactly_the_three_tables() -> None:
    entries = canonical_schema(_script())
    tables = [name for kind, name, *_ in entries if kind == "table"]
    assert tables == ["passphrase_slot", "vault_header", "vault_record"]
    for kind, name, _, _, sql in entries:
        if kind != "table":
            assert kind == "index"
            assert name.startswith("sqlite_autoindex_")
            assert sql is None


def test_commits_are_flushed_with_their_directory(tmp_path: Path) -> None:
    (tmp_path / "x").touch()
    with closing(open_connection(tmp_path / "x")) as conn:
        assert (pragma(conn, "synchronous"), pragma(conn, "fullfsync")) == (3, 1)


def test_independently_built_canonical_database_is_accepted(tmp_path: Path) -> None:
    path = tmp_path / "vault.lvault"
    build(path, "")
    for opener in (VaultStore.open_untrusted_snapshot, VaultStore.open):
        with opener(path) as store:
            loaded = store.load()
        assert loaded.header == fixture().snapshot.header
        assert list(loaded.records) == ordered(fixture().snapshot)


def test_independent_fixture_loads_structurally(tmp_path: Path) -> None:
    path = tmp_path / "v1-structural.sqlite"
    path.write_bytes((FIXTURES / "v1-structural.sqlite").read_bytes())
    with VaultStore.open_untrusted_snapshot(path) as store:
        store.load().validate_structure()
    assert files(tmp_path) == ["v1-structural.sqlite"]


SCHEMA_ERROR = StorageErrorKind.INVALID_SCHEMA


@pytest.mark.parametrize(
    ("change", "kind"),
    [
        ("CREATE TABLE extra (value BLOB) STRICT", SCHEMA_ERROR),
        (
            "CREATE TRIGGER audit AFTER UPDATE ON vault_header BEGIN SELECT 1; END",
            SCHEMA_ERROR,
        ),
        ("CREATE VIEW records AS SELECT record_id FROM vault_record", SCHEMA_ERROR),
        ("CREATE INDEX by_generation ON vault_record (generation)", SCHEMA_ERROR),
        ("ALTER TABLE vault_record ADD COLUMN label TEXT", SCHEMA_ERROR),
        ("PRAGMA user_version = 2", StorageErrorKind.UNSUPPORTED_VERSION),
        ("PRAGMA user_version = 0", StorageErrorKind.UNSUPPORTED_VERSION),
        ("PRAGMA application_id = 1", StorageErrorKind.WRONG_FORMAT),
        ("PRAGMA journal_mode = WAL", StorageErrorKind.FORMAT),
    ],
)
def test_schema_deviations_are_rejected(
    tmp_path: Path, change: str, kind: StorageErrorKind
) -> None:
    path = tmp_path / "vault.lvault"
    build(path, change)
    before = path.read_bytes()
    detail = INVALID_SNAPSHOT if kind is StorageErrorKind.FORMAT else None
    for opener in (VaultStore.open, VaultStore.open_untrusted_snapshot):
        with fails(kind, detail):
            opener(path)
    assert path.read_bytes() == before
    assert files(tmp_path) == ["vault.lvault"]


@pytest.mark.parametrize(
    "change",
    [
        "DELETE FROM passphrase_slot",
        "UPDATE vault_record SET generation = x'0000000000000002'",
    ],
)
def test_row_violations_are_rejected_on_load(tmp_path: Path, change: str) -> None:
    path = tmp_path / "vault.lvault"
    build(path, change)
    with fails(StorageErrorKind.FORMAT, INVALID_SNAPSHOT):
        load(path)


def test_corrupt_files_are_rejected(tmp_path: Path) -> None:
    source = tmp_path / "source.lvault"
    VaultStore.create(source, fixture().snapshot).close()
    data = source.read_bytes()

    def check(contents: bytes) -> StorageError:
        path = tmp_path / "damaged.lvault"
        path.write_bytes(contents)
        with pytest.raises(StorageError) as caught:
            VaultStore.open(path)
        with pytest.raises(StorageError):
            VaultStore.open_untrusted_snapshot(path)
        return caught.value

    def flip(offset: int) -> bytes:
        changed = bytearray(data)
        changed[offset] ^= 1
        return bytes(changed)

    for contents, kind in (
        (b"", FormatErrorKind.TRUNCATED),
        (data[:50], FormatErrorKind.TRUNCATED),
        (data[:-4096], FormatErrorKind.INVALID_SNAPSHOT),
        (data[:-7], FormatErrorKind.INVALID_SNAPSHOT),
    ):
        assert check(contents) == StorageError(StorageErrorKind.FORMAT, FormatError(kind))
    assert check(b"\x42" * 8192).kind is StorageErrorKind.WRONG_FORMAT
    # Magic, page size, write version, payload fraction, page count, schema
    # format, encoding, user version, application id, reserved, valid-for.
    for offset in (0, 16, 18, 21, 28, 44, 56, 60, 68, 72, 92):
        assert check(flip(offset)).kind is not SCHEMA_ERROR
    # Damage in the schema page is caught by SQLite or the schema check.
    check(data[:100] + b"\xff" * (4096 - 100) + data[4096:])


def test_swapped_root_pages_are_rejected(tmp_path: Path) -> None:
    """The schema text stays identical but each table points at another
    table's rows; verification compares root pages too."""
    path = tmp_path / "vault.lvault"
    VaultStore.create(path, fixture().snapshot).close()
    execute(
        path,
        "PRAGMA writable_schema = ON;"
        "UPDATE sqlite_schema SET rootpage = CASE name"
        " WHEN 'vault_header' THEN 3 WHEN 'passphrase_slot' THEN 2 END"
        " WHERE name IN ('vault_header', 'passphrase_slot');"
        "PRAGMA writable_schema = OFF;",
    )
    for opener in (VaultStore.open_untrusted_snapshot, VaultStore.open):
        with fails(SCHEMA_ERROR):
            opener(path)


def test_errors_display_without_data() -> None:
    code = StorageError(StorageErrorKind.SQLITE, sqlite3.SQLITE_CORRUPT)
    assert str(code) == "SQLite error code 11"
    source = sqlite3.OperationalError("synthetic message")
    source.sqlite_errorcode = sqlite3.SQLITE_BUSY
    error = from_sqlite(source)
    assert error.kind is StorageErrorKind.BUSY
    assert "synthetic" not in str(error)
