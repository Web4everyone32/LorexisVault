"""The agent authorization state file: one row of opaque sealed state.

This is a separate SQLite file next to the vault, not part of it. Like the
rest of this package it never receives a key. See ADR 0010.
"""

import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from lorexisvault.vault_format import FormatErrorKind, v1
from lorexisvault.vault_format.v1 import AgentStateId, VaultId

from .database import blob, check_profile, open_connection, schema_script, transaction
from .errors import StorageError, StorageErrorKind, format_failure, translated
from .files import TempFile, refuse_existing, refuse_wal_sidecars

APPLICATION_ID = 0x4C56_4153
"""ASCII ``LVAS``."""
MAX_AGENT_STATE_BYTES = 1024 * 1024
"""Largest sealed state object."""
_PATIENT_TIMEOUT_MS = 30_000
"""How long the user's own operations wait for the lock. SQLite's lock is not
fair, and the agents to be stopped may be the ones holding it."""
_CONNECT_ATTEMPTS = 6


def _script() -> str:
    return schema_script("lorexisvault.storage", "agent_state.sql")


@dataclass(frozen=True, slots=True)
class AgentStateRow:
    """The single row of an agent state file. Nothing in it is authenticated."""

    vault_id: VaultId
    state_id: AgentStateId
    """The random identifier given to this file when it was created."""
    disable_requested: bool
    """Whether the user asked to disable agents without unlocking the vault."""
    sealed_state: bytes = field(repr=False)


class AgentStateFile:
    """An agent state file, by path.

    Every operation opens the file, takes SQLite's write lock before reading,
    checks the identity, version, and exact schema, and closes the file. No
    connection is kept, so a process cannot go on using a file that was
    deleted or replaced. The file is only ever read through SQLite here,
    because on Unix, closing any other handle would drop this process's locks.

    Every process must name the file by the same path. SQLite finds a crashed
    writer's journal by name, so a link could miss it.
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    @translated()
    def create(self, row: AgentStateRow) -> None:
        """Create the file, published complete and without replacing anything."""
        _check_len(row.sealed_state)
        refuse_existing(self.path)
        with TempFile(self.path) as temp:
            with closing(open_connection(temp.path)) as conn:
                conn.executescript(_script())
                with transaction(conn, write=True):
                    conn.execute(
                        "INSERT INTO agent_state "
                        "(singleton, vault_id, state_id, disable_requested, sealed_state) "
                        "VALUES (1, ?, ?, ?, ?)",
                        (row.vault_id, row.state_id, row.disable_requested, row.sealed_state),
                    )
            temp.seal()
            temp.publish(self.path)

    @translated()
    def update[T](
        self, change: Callable[[AgentStateRow], tuple[bytes | None, T]], *, patient: bool = False
    ) -> T:
        """Run ``change`` on the stored row under the exclusive write lock.

        If it returns a new sealed state, that replaces the stored one and the
        disable request is cleared, so ``change`` must already have applied
        the request. Its value is returned only after the commit succeeded. If
        ``change`` or any step fails, nothing is stored, except that a failed
        commit may in rare cases still have taken effect.

        A patient update waits up to about 30 seconds for the lock instead of
        five, so that busy agents cannot easily keep the user out.
        """
        with self._transaction(patient=patient) as conn:
            sealed, value = change(_read_row(conn))
            if sealed is not None:
                _check_len(sealed)
                _require_one(
                    conn.execute(
                        "UPDATE agent_state SET sealed_state = ?, disable_requested = 0 "
                        "WHERE singleton = 1",
                        (sealed,),
                    )
                )
        return value

    @translated()
    def request_disable(self) -> None:
        """Record the user's request to disable agents.

        It needs no key and works whatever the sealed state holds. The next
        authenticated update applies it. It waits as a patient update does.
        """
        with self._transaction(patient=True) as conn:
            _require_one(
                conn.execute("UPDATE agent_state SET disable_requested = 1 WHERE singleton = 1")
            )

    @contextmanager
    def _transaction(self, *, patient: bool) -> Iterator[sqlite3.Connection]:
        # Computed first, so that no transaction waits for it.
        script = _script()
        with closing(self._connect(patient=patient)) as conn, transaction(conn, write=True):
            check_profile(conn, APPLICATION_ID, script)
            yield conn

    def _connect(self, *, patient: bool) -> sqlite3.Connection:
        refuse_wal_sidecars(self.path)
        attempt = 1
        while True:
            try:
                conn = open_connection(self.path)
                break
            except sqlite3.OperationalError as error:
                busy = error.sqlite_errorcode & 0xFF in (
                    sqlite3.SQLITE_BUSY,
                    sqlite3.SQLITE_LOCKED,
                )
                if not (patient and busy and attempt < _CONNECT_ATTEMPTS):
                    raise
                attempt += 1
        if patient:
            conn.execute(f"PRAGMA busy_timeout = {_PATIENT_TIMEOUT_MS}")
        return conn


def _require_one(cursor: sqlite3.Cursor) -> None:
    if cursor.rowcount != 1:
        raise format_failure(FormatErrorKind.INVALID_SNAPSHOT)


def _check_len(sealed: bytes) -> None:
    if not sealed:
        raise format_failure(FormatErrorKind.TRUNCATED)
    if len(sealed) > MAX_AGENT_STATE_BYTES:
        raise StorageError(StorageErrorKind.TOO_LARGE)


def _read_row(conn: sqlite3.Connection) -> AgentStateRow:
    row = conn.execute(
        "SELECT vault_id, state_id, disable_requested, sealed_state "
        "FROM agent_state WHERE singleton = 1"
    ).fetchone()
    if row is None:
        raise format_failure(FormatErrorKind.INVALID_SNAPSHOT)
    vault_id, state_id, disable, sealed = row
    _check_len(blob(sealed))
    return AgentStateRow(
        v1.vault_id(blob(vault_id, 16)),
        v1.agent_state_id(blob(state_id, 16)),
        # Anything but an exact zero counts as a request to disable.
        disable != 0,
        sealed,
    )
