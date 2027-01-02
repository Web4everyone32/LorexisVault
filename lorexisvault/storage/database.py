"""Hardened SQLite connections and exact schema checks."""

import os
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from functools import cache
from importlib import resources
from pathlib import Path
from urllib.parse import quote_from_bytes

from lorexisvault.utilities.errors import IoKind
from lorexisvault.vault_format import FormatErrorKind

from .errors import StorageError, StorageErrorKind, format_failure, io_failure

PAGE_SIZE = 4096
BUSY_TIMEOUT = 5.0
_MAX_LENGTH = 16 * 1024 * 1024 + 64 * 1024
"""The largest object plus room for the identifier, generation, and record
header, since SQLite applies the length limit to whole rows as well."""

type SchemaEntry = tuple[str, str, str, int, str | None]
"""One ``sqlite_schema`` entry, including its root page."""

_CONFIG = {
    sqlite3.SQLITE_DBCONFIG_DEFENSIVE: True,
    sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA: False,
    sqlite3.SQLITE_DBCONFIG_ENABLE_TRIGGER: False,
    sqlite3.SQLITE_DBCONFIG_ENABLE_VIEW: False,
    sqlite3.SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION: False,
    sqlite3.SQLITE_DBCONFIG_DQS_DDL: False,
    sqlite3.SQLITE_DBCONFIG_DQS_DML: False,
    sqlite3.SQLITE_DBCONFIG_WRITABLE_SCHEMA: False,
}
_LIMITS = {
    sqlite3.SQLITE_LIMIT_LENGTH: _MAX_LENGTH,
    sqlite3.SQLITE_LIMIT_SQL_LENGTH: 64 * 1024,
    sqlite3.SQLITE_LIMIT_COLUMN: 64,
    sqlite3.SQLITE_LIMIT_EXPR_DEPTH: 64,
    sqlite3.SQLITE_LIMIT_COMPOUND_SELECT: 4,
    sqlite3.SQLITE_LIMIT_VDBE_OP: 100_000,
    sqlite3.SQLITE_LIMIT_FUNCTION_ARG: 8,
    sqlite3.SQLITE_LIMIT_ATTACHED: 0,
    sqlite3.SQLITE_LIMIT_LIKE_PATTERN_LENGTH: 64,
    sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER: 16,
    sqlite3.SQLITE_LIMIT_TRIGGER_DEPTH: 1,
    sqlite3.SQLITE_LIMIT_WORKER_THREADS: 0,
}


def open_connection(path: Path, *, read_only: bool = False) -> sqlite3.Connection:
    """Open an existing database with the hardening settings."""
    name = os.fsencode(path)
    if b"\0" in name:
        raise io_failure(IoKind.INVALID_INPUT)
    # Every character is quoted, so no part of the path is read as an option.
    uri = f"file:{quote_from_bytes(name, safe='')}?mode={'ro' if read_only else 'rw'}"
    return _configured(
        sqlite3.connect(
            uri, uri=True, timeout=BUSY_TIMEOUT, isolation_level=None, check_same_thread=False
        )
    )


def _configured(conn: sqlite3.Connection) -> sqlite3.Connection:
    """Apply the settings that every connection uses, or close it.

    ``EXTRA`` and ``fullfsync`` make a commit survive power loss before it is
    reported. With a rollback journal the commit point is the journal's
    removal, and only ``EXTRA`` flushes the directory after it. SQLite cannot
    flush directories on Windows.
    """
    try:
        for option, enabled in _CONFIG.items():
            conn.setconfig(option, enabled)
            if conn.getconfig(option) != enabled:
                raise StorageError(StorageErrorKind.SQLITE, sqlite3.SQLITE_ERROR)
        for category, limit in _LIMITS.items():
            conn.setlimit(category, limit)
        conn.executescript(
            "PRAGMA trusted_schema = OFF;"
            "PRAGMA synchronous = EXTRA;"
            "PRAGMA fullfsync = ON;"
            "PRAGMA secure_delete = ON;"
            "PRAGMA cell_size_check = ON;"
            "PRAGMA max_page_count = 262144;"
        )
    except BaseException:
        conn.close()
        raise
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection, *, write: bool = False) -> Iterator[None]:
    """Run one transaction and roll it back on any failure."""
    conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
    try:
        yield
        conn.execute("COMMIT")
    finally:
        if conn.in_transaction:
            conn.execute("ROLLBACK")


def pragma(conn: sqlite3.Connection, name: str) -> object:
    """The value of a pragma. ``name`` is always a constant."""
    row = conn.execute(f"PRAGMA {name}").fetchone()
    return row[0] if row else None


def require_delete_journal(conn: sqlite3.Connection, *, change: bool = False) -> None:
    mode = pragma(conn, "journal_mode = DELETE" if change else "journal_mode")
    if not isinstance(mode, str) or mode.lower() != "delete":
        raise StorageError(StorageErrorKind.INVALID_SCHEMA)


@cache
def schema_script(package: str, name: str) -> str:
    """A bundled schema script with normalized line endings."""
    text = resources.files(package).joinpath("schema", name).read_text("utf-8")
    return text.replace("\r\n", "\n")


@cache
def canonical_schema(script: str) -> tuple[SchemaEntry, ...]:
    """The entries that a script produces, with implicit indexes."""
    with closing(_configured(sqlite3.connect(":memory:", isolation_level=None))) as conn:
        conn.executescript(script)
        return schema_entries(conn)


def schema_entries(conn: sqlite3.Connection) -> tuple[SchemaEntry, ...]:
    entries: list[SchemaEntry] = []
    try:
        rows = conn.execute(
            "SELECT type, name, tbl_name, rootpage, sql FROM sqlite_schema "
            "ORDER BY type, name LIMIT 64"
        ).fetchall()
    except sqlite3.OperationalError as error:
        # Text that is not UTF-8 is reported without a result code.
        if getattr(error, "sqlite_errorcode", None) is None:
            raise StorageError(StorageErrorKind.INVALID_SCHEMA) from None
        raise
    for kind, name, table, root, sql in rows:
        if not (
            isinstance(kind, str)
            and isinstance(name, str)
            and isinstance(table, str)
            and isinstance(root, int)
            and (sql is None or isinstance(sql, str))
        ):
            raise StorageError(StorageErrorKind.INVALID_SCHEMA)
        entries.append((kind, name, table, root, sql and sql.replace("\r\n", "\n")))
    return tuple(entries)


def check_profile(conn: sqlite3.Connection, application_id: int, script: str) -> None:
    """Check the file identity, version, pragmas, and exact schema.

    No extra table, column, index, view, trigger, or virtual table is
    accepted, and the stored SQL must match the canonical text.
    """
    if pragma(conn, "application_id") != application_id:
        raise StorageError(StorageErrorKind.WRONG_FORMAT)
    if pragma(conn, "user_version") != 1:
        raise StorageError(StorageErrorKind.UNSUPPORTED_VERSION)
    if pragma(conn, "page_size") != PAGE_SIZE:
        raise StorageError(StorageErrorKind.INVALID_SCHEMA)
    require_delete_journal(conn)
    if schema_entries(conn) != canonical_schema(script):
        raise StorageError(StorageErrorKind.INVALID_SCHEMA)


def blob(value: object, length: int | None = None) -> bytes:
    """Require a stored blob, of exactly ``length`` bytes if given."""
    if not isinstance(value, bytes) or (length is not None and len(value) != length):
        raise format_failure(FormatErrorKind.MALFORMED)
    return value


def integer(value: object) -> int:
    """Require a stored integer that fits an unsigned 32-bit parameter."""
    if not isinstance(value, int):
        raise format_failure(FormatErrorKind.MALFORMED)
    if not 0 <= value < 1 << 32:
        raise format_failure(FormatErrorKind.INVALID_PARAMETERS)
    return value
