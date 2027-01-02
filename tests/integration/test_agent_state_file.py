"""The agent state file: exact schema, locking, and interrupted writes."""

import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

import pytest

from lorexisvault.storage import (
    MAX_AGENT_STATE_BYTES,
    AgentStateFile,
    AgentStateRow,
    StorageError,
    StorageErrorKind,
    VaultStore,
)
from lorexisvault.vault_format import FormatError, FormatErrorKind, v1
from tests.helpers import fails

from .storage import execute, files, fixture, held_lock

ROW = AgentStateRow(
    v1.vault_id(b"\x01" * 16), v1.agent_state_id(b"\x02" * 16), False, b"\xab" * 5000
)


@pytest.fixture
def file(tmp_path: Path) -> AgentStateFile:
    file = AgentStateFile(tmp_path / "agents.lvagent")
    file.create(ROW)
    return file


def read(file: AgentStateFile) -> AgentStateRow:
    return file.update(lambda row: (None, row))


def test_a_row_round_trips_and_updates_clear_the_disable_request(file: AgentStateFile) -> None:
    assert files(file.path.parent) == ["agents.lvagent"]
    assert read(file) == ROW
    file.request_disable()
    assert read(file) == replace(ROW, disable_requested=True)

    def change(row: AgentStateRow) -> tuple[bytes, int]:
        assert row.disable_requested
        return b"\x07" * 9, 42

    assert file.update(change) == 42
    assert read(file) == replace(ROW, sealed_state=b"\x07" * 9)
    assert files(file.path.parent) == ["agents.lvagent"]


def test_failures_store_nothing(file: AgentStateFile) -> None:
    def refuse(_: AgentStateRow) -> tuple[bytes, None]:
        raise StorageError(StorageErrorKind.CONFLICT)

    with fails(StorageErrorKind.CONFLICT):
        file.update(refuse)
    with fails(StorageErrorKind.TOO_LARGE):
        file.update(lambda _: (bytes(MAX_AGENT_STATE_BYTES + 1), None))
    with fails(StorageErrorKind.FORMAT, FormatError(FormatErrorKind.TRUNCATED)):
        file.update(lambda _: (b"", None))
    assert read(file) == ROW
    largest = b"\x01" * MAX_AGENT_STATE_BYTES
    file.update(lambda _: (largest, None))
    assert read(file).sealed_state == largest


def test_create_never_replaces_and_nothing_is_created_implicitly(file: AgentStateFile) -> None:
    missing = AgentStateFile(file.path.with_name("missing.lvagent"))
    with fails(StorageErrorKind.NOT_FOUND):
        read(missing)
    with fails(StorageErrorKind.NOT_FOUND):
        missing.request_disable()
    with fails(StorageErrorKind.ALREADY_EXISTS):
        file.create(replace(ROW, sealed_state=b"\x01"))
    assert read(file) == ROW
    assert files(file.path.parent) == ["agents.lvagent"]


def test_a_held_lock_blocks_updates_and_delays_a_disable_request(file: AgentStateFile) -> None:
    with ThreadPoolExecutor(1) as pool:
        with contextmanager(held_lock)(file.path):
            # It outlasts the busy timeout that ends other operations.
            disable = pool.submit(file.request_disable)
            with fails(StorageErrorKind.BUSY):
                read(file)
            assert not disable.done()
        disable.result()
    assert read(file).disable_requested


@pytest.mark.parametrize(
    ("sql", "kind"),
    [
        ("PRAGMA application_id = 1", StorageErrorKind.WRONG_FORMAT),
        ("PRAGMA user_version = 2", StorageErrorKind.UNSUPPORTED_VERSION),
        ("CREATE TABLE extra (a)", StorageErrorKind.INVALID_SCHEMA),
        (
            "CREATE TRIGGER t AFTER UPDATE ON agent_state BEGIN SELECT 1; END",
            StorageErrorKind.INVALID_SCHEMA,
        ),
        ("ALTER TABLE agent_state ADD COLUMN extra INTEGER", StorageErrorKind.INVALID_SCHEMA),
        ("DELETE FROM agent_state", StorageErrorKind.FORMAT),
    ],
)
def test_files_outside_the_profile_are_rejected(
    file: AgentStateFile, sql: str, kind: StorageErrorKind
) -> None:
    execute(file.path, sql)
    with fails(kind):
        read(file)
    with fails(kind):
        file.request_disable()


def test_vaults_and_agent_state_are_not_interchangeable(file: AgentStateFile) -> None:
    text = file.path.with_name("text.lvagent")
    text.write_bytes(b"x" * 8192)
    vault = file.path.with_name("vault.lvault")
    VaultStore.create(vault, fixture().snapshot).close()
    before = vault.read_bytes()
    for other in (text, vault):
        with fails(StorageErrorKind.WRONG_FORMAT):
            read(AgentStateFile(other))
        with fails(StorageErrorKind.WRONG_FORMAT):
            AgentStateFile(other).request_disable()
    assert vault.read_bytes() == before
    with fails(StorageErrorKind.WRONG_FORMAT):
        VaultStore.open(file.path)


def test_an_interrupted_write_is_rolled_back(file: AgentStateFile) -> None:
    command = [
        sys.executable, "-m", "tests.integration.interrupted_writer", "agent", str(file.path)
    ]  # fmt: skip
    root = Path(__file__).parents[2]
    done = subprocess.run(command, cwd=root, capture_output=True, text=True, check=False)
    assert done.returncode == 3, done.stderr
    assert "agents.lvagent-journal" in files(file.path.parent)
    assert read(file) == ROW
    assert files(file.path.parent) == ["agents.lvagent"]
