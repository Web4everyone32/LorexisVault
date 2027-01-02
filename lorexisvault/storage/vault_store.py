"""Transactional SQLite persistence for v1 vault rows."""

import sqlite3
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager, suppress
from pathlib import Path

from lorexisvault.vault_format import FormatError, FormatErrorKind, preflight_snapshot, v1
from lorexisvault.vault_format.v1 import PassphraseSlot, RecordRow, VaultHeader, VaultSnapshot

from .database import (
    blob,
    check_profile,
    integer,
    open_connection,
    require_delete_journal,
    schema_script,
    transaction,
)
from .errors import StorageError, StorageErrorKind, format_failure, translated
from .files import (
    TempFile,
    check_rollback_header,
    exists,
    read_header,
    refuse_existing,
    refuse_wal_sidecars,
    sidecar,
    transaction_gate,
)

APPLICATION_ID = 0x4C56_4C54
"""ASCII ``LVLT``."""
_BACKUP_ATTEMPTS = 50
_BACKUP_PAUSE = 0.1
_PREFLIGHT_ATTEMPTS = 3
_PREFLIGHT_PAUSE = 0.05

_INSERT_HEADER = (
    "INSERT INTO vault_header (singleton, vault_id, active_generation, sealed_manifest) "
    "VALUES (1, ?, ?, ?)"
)
_UPDATE_HEADER = (
    "UPDATE vault_header SET vault_id = ?, active_generation = ?, sealed_manifest = ? "
    "WHERE singleton = 1"
)
_INSERT_SLOT = (
    "INSERT INTO passphrase_slot (singleton, salt, memory_kib, passes, lanes, wrapped_key) "
    "VALUES (1, ?, ?, ?, ?, ?)"
)
_UPDATE_SLOT = (
    "UPDATE passphrase_slot SET salt = ?, memory_kib = ?, passes = ?, lanes = ?, "
    "wrapped_key = ? WHERE singleton = 1"
)
_UPSERT_RECORD = (
    "INSERT INTO vault_record (record_id, generation, envelope) VALUES (?, ?, ?) "
    "ON CONFLICT (record_id) DO UPDATE SET generation = excluded.generation, "
    "envelope = excluded.envelope"
)


def _script() -> str:
    return schema_script("lorexisvault.vault_format", "v1.sql")


class VaultStore:
    """An open v1 vault database.

    It stores only encrypted rows and never receives a passphrase or a key.
    Close it, or use it as a context manager, to release the file.
    """

    def __init__(self, conn: sqlite3.Connection, path: Path) -> None:
        self._conn = conn
        self._path = path

    def __repr__(self) -> str:
        return f"VaultStore({str(self._path)!r})"

    def __enter__(self) -> "VaultStore":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self._conn.close()

    @property
    def path(self) -> Path:
        """The path this store was opened with."""
        return self._path

    @classmethod
    @translated()
    def create(cls, path: Path, snapshot: VaultSnapshot) -> "VaultStore":
        """Create a vault file holding ``snapshot``.

        The rows are written to a temporary sibling, which is closed, flushed,
        and checked, then published so an existing file is never replaced. The
        published file is reopened and must load back unchanged; otherwise it
        is removed and the error is raised.

        An error means that no new file remains at ``path``, with two limits.
        The vault is kept if another connection holds it locked, because
        someone else is then using it. And if flushing the parent directory
        fails, the removal of the published file may not be durable either:
        after a crash it can reappear, as a complete vault and never a partial
        one.
        """
        snapshot.validate_structure()
        refuse_existing(path)
        with TempFile(path) as temp:
            with closing(open_connection(temp.path)) as conn:
                conn.executescript(_script())
                with transaction(conn, write=True):
                    _write_header_and_slot(conn, snapshot, _INSERT_HEADER, _INSERT_SLOT)
                    conn.executemany(_UPSERT_RECORD, map(_row, snapshot.records))
            temp.seal()
            temp.publish(path)
        return cls._open_published_or_remove(path, snapshot)

    @classmethod
    def _open_published_or_remove(cls, path: Path, snapshot: VaultSnapshot) -> "VaultStore":
        """Reopen the vault that ``create`` published and require its contents."""
        try:
            with _closed_on_failure(cls.open(path)) as store:
                if not _same_snapshot(store.load(), snapshot):
                    raise format_failure(FormatErrorKind.INVALID_SNAPSHOT)
            return store
        except StorageError as error:
            # Another process may already use the new file if it is locked.
            if error.kind is not StorageErrorKind.BUSY:
                with suppress(OSError):
                    path.unlink()
            raise

    @classmethod
    @translated()
    def open(cls, path: Path) -> "VaultStore":
        """Open an existing vault for reading and writing.

        A closed vault is preflighted before SQLite opens it. If a rollback
        journal is present, SQLite performs its hot-journal recovery first and
        the recovered file is then checked. WAL files and sidecars are
        rejected.
        """
        refuse_wal_sidecars(path)
        journal = sidecar(path, "-journal")
        # With a journal present, SQLite recovers or waits for the writer and
        # the file is checked afterwards under a shared lock. Another process
        # may also commit between the journal check and the header read, so a
        # failed preflight is retried before it is reported.
        for attempt in range(1, _PREFLIGHT_ATTEMPTS + 1):
            header, length = read_header(path)
            check_rollback_header(header)
            if exists(journal):
                break
            try:
                preflight_snapshot(header, length)
                break
            except FormatError as error:
                if exists(journal):
                    break
                if attempt == _PREFLIGHT_ATTEMPTS:
                    raise _preflight_error(error) from None
            _pause_before_retry()
        return cls._open_verified(path, read_only=False)

    @classmethod
    @translated()
    def open_untrusted_snapshot(cls, path: Path) -> "VaultStore":
        """Open a standalone snapshot read-only, such as staged restore input.

        The file must have no journal sidecars and must pass the snapshot
        preflight before SQLite opens it.
        """
        refuse_wal_sidecars(path)
        if exists(sidecar(path, "-journal")):
            raise format_failure(FormatErrorKind.INVALID_SNAPSHOT)
        _preflight(path)
        return cls._open_verified(path, read_only=True)

    @classmethod
    def _open_verified(cls, path: Path, *, read_only: bool) -> "VaultStore":
        store = cls(open_connection(path, read_only=read_only), path)
        with _closed_on_failure(store):
            verify(store._conn, path)
            require_delete_journal(store._conn, change=True)
        return store

    @translated()
    def load(self) -> VaultSnapshot:
        """Read all rows in one read transaction and check their structure."""
        with transaction_gate(), transaction(self._conn):
            return _read_snapshot(self._conn)

    @translated()
    def commit(self, base: VaultSnapshot, following: VaultSnapshot) -> None:
        """Atomically replace the stored rows ``base`` with ``following``.

        The stored rows must equal ``base`` exactly, regardless of record
        order, inside the write transaction. ``following`` must be valid and
        keep the vault identifier. Any failure rolls back and leaves ``base``.
        """
        following.validate_structure()
        if following.header.vault_id != base.header.vault_id:
            raise StorageError(StorageErrorKind.CONFLICT)
        with transaction_gate(), transaction(self._conn, write=True):
            stored = _read_snapshot(self._conn)
            if not _same_snapshot(stored, base):
                raise StorageError(StorageErrorKind.CONFLICT)
            _write_header_and_slot(self._conn, following, _UPDATE_HEADER, _UPDATE_SLOT)
            old = {row.record_id: row for row in stored.records}
            new = {row.record_id: row for row in following.records}
            for record_id in old.keys() - new.keys():
                deleted = self._conn.execute(
                    "DELETE FROM vault_record WHERE record_id = ?", (record_id,)
                )
                if deleted.rowcount != 1:
                    raise StorageError(StorageErrorKind.CONFLICT)
            for record_id, row in new.items():
                if old.get(record_id) != row:
                    self._conn.execute(_UPSERT_RECORD, _row(row))

    @translated()
    def backup_to(self, destination: Path) -> None:
        """Write a consistent standalone copy of the vault.

        The copy is made with the SQLite backup API into a temporary sibling
        of the destination, closed, flushed, preflighted, opened as an
        untrusted snapshot, and then published without replacing any file.
        """
        refuse_existing(destination)
        with TempFile(destination) as temp:
            with closing(open_connection(temp.path)) as target:
                with transaction_gate():
                    _copy_all(self._conn, target)
                require_delete_journal(target, change=True)
            temp.seal()
            _preflight(temp.path)
            with self.open_untrusted_snapshot(temp.path) as copy:
                copy.load()
            temp.publish(destination)


@contextmanager
def _closed_on_failure(store: VaultStore) -> Iterator[VaultStore]:
    try:
        yield store
    except BaseException:
        store.close()
        raise


def _preflight(path: Path) -> None:
    header, length = read_header(path)
    try:
        preflight_snapshot(header, length)
    except FormatError as error:
        raise _preflight_error(error) from None


def _preflight_error(error: FormatError) -> StorageError:
    """Report a wrong identity or version alike, whichever check detects it."""
    match error.kind:
        case FormatErrorKind.WRONG_FORMAT:
            return StorageError(StorageErrorKind.WRONG_FORMAT)
        case FormatErrorKind.UNSUPPORTED_VERSION:
            return StorageError(StorageErrorKind.UNSUPPORTED_VERSION)
        case _:
            return StorageError(StorageErrorKind.FORMAT, error)


def verify(conn: sqlite3.Connection, path: Path) -> None:
    """Check the schema under a read lock and then the file's raw header.

    The first read performs any hot-journal recovery. The header is read
    through a separate handle, which must not happen while this connection
    holds a lock. Another process can therefore commit between the two checks
    and be caught halfway, so a failed header check is repeated.
    """
    for attempt in range(1, _PREFLIGHT_ATTEMPTS + 1):
        verify_schema(conn)
        try:
            header, length = read_header(path)
            check_rollback_header(header)
            preflight_snapshot(header, length)
            return
        except (StorageError, FormatError) as error:
            if attempt == _PREFLIGHT_ATTEMPTS:
                if isinstance(error, FormatError):
                    raise _preflight_error(error) from None
                raise
        _pause_before_retry()


def _pause_before_retry() -> None:
    """Give another process time to finish a commit."""
    time.sleep(_PREFLIGHT_PAUSE)


def verify_schema(conn: sqlite3.Connection) -> None:
    script = _script()
    with transaction_gate(), transaction(conn):
        # This read takes the shared lock and recovers a hot journal.
        conn.execute("SELECT count(*) FROM sqlite_schema").fetchone()
        check_profile(conn, APPLICATION_ID, script)


def _copy_all(source: sqlite3.Connection, target: sqlite3.Connection) -> None:
    """Copy every page in a single step, under one read lock."""
    attempts = 0

    def progress(status: int, _remaining: int, _total: int) -> None:
        nonlocal attempts
        attempts += 1
        if status != sqlite3.SQLITE_DONE and attempts >= _BACKUP_ATTEMPTS:
            raise StorageError(StorageErrorKind.BUSY)

    source.backup(target, pages=-1, progress=progress, sleep=_BACKUP_PAUSE)


def _read_snapshot(conn: sqlite3.Connection) -> VaultSnapshot:
    headers = conn.execute(
        "SELECT vault_id, active_generation, sealed_manifest FROM vault_header LIMIT 2"
    ).fetchall()
    slots = conn.execute(
        "SELECT salt, memory_kib, passes, lanes, wrapped_key FROM passphrase_slot LIMIT 2"
    ).fetchall()
    if len(headers) != 1 or len(slots) != 1:
        raise format_failure(FormatErrorKind.INVALID_SNAPSHOT)
    vault_id, generation, manifest = headers[0]
    salt, memory_kib, passes, lanes, wrapped_key = slots[0]
    header = VaultHeader(
        v1.vault_id(blob(vault_id, 16)), v1.decode_generation(blob(generation, 8)), blob(manifest)
    )
    slot = PassphraseSlot(
        blob(salt, 16), integer(memory_kib), integer(passes), integer(lanes), blob(wrapped_key, 40)
    )
    records: list[RecordRow] = []
    for record_id, record_generation, envelope in conn.execute(
        "SELECT record_id, generation, envelope FROM vault_record ORDER BY record_id LIMIT ?",
        (v1.MAX_RECORDS + 1,),
    ):
        if len(records) >= v1.MAX_RECORDS:
            raise format_failure(FormatErrorKind.TOO_LARGE)
        records.append(
            RecordRow(
                v1.record_id(blob(record_id, 16)),
                v1.decode_generation(blob(record_generation, 8)),
                blob(envelope),
            )
        )
    snapshot = VaultSnapshot(header, slot, tuple(records))
    snapshot.validate_structure()
    return snapshot


def _row(record: RecordRow) -> tuple[bytes, bytes, bytes]:
    return record.record_id, v1.encode_generation(record.generation), record.envelope


def _write_header_and_slot(
    conn: sqlite3.Connection, snapshot: VaultSnapshot, header_sql: str, slot_sql: str
) -> None:
    header, slot = snapshot.header, snapshot.slot
    for sql, values in (
        (
            header_sql,
            (
                header.vault_id,
                v1.encode_generation(header.active_generation),
                header.sealed_manifest,
            ),
        ),
        (slot_sql, (slot.salt, slot.memory_kib, slot.passes, slot.lanes, slot.wrapped_key)),
    ):
        if conn.execute(sql, values).rowcount != 1:
            raise format_failure(FormatErrorKind.INVALID_SNAPSHOT)


def _same_snapshot(first: VaultSnapshot, second: VaultSnapshot) -> bool:
    """Compare snapshots exactly, ignoring record order."""
    return (
        first.header == second.header
        and first.slot == second.slot
        and sorted(map(_row, first.records)) == sorted(map(_row, second.records))
    )
