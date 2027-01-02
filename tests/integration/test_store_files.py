"""Publishing, header reads, leftovers, and file permissions."""

import errno
import os
import queue
import re
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest

from lorexisvault.core import UnlockedVault
from lorexisvault.storage import (
    STALE_TEMPORARY_MIN_AGE,
    StorageErrorKind,
    VaultStore,
    broad_access_warning,
    has_reserved_suffix,
    parse_temp_name,
    remove_stale_temporary,
    stale_temporaries,
    vault_store,
)
from lorexisvault.storage import files as store_files
from lorexisvault.storage.database import open_connection
from lorexisvault.storage.errors import translated
from lorexisvault.storage.files import (
    TempFile,
    copy_body,
    copy_new,
    create_owner_only,
    header_gate,
    links_unsupported,
    publish_new,
    read_header,
    same_contents,
    transaction_gate,
)
from lorexisvault.storage.permissions import broad_readers
from lorexisvault.storage.temporaries import temp_name
from lorexisvault.utilities.errors import IoKind
from lorexisvault.vault_format import FormatError, FormatErrorKind
from tests.helpers import fails

from .storage import PASSPHRASE, execute, files, fixture, load

EXISTS = StorageErrorKind.ALREADY_EXISTS
IO = StorageErrorKind.IO
WINDOWS = sys.platform == "win32"
LEFTOVER = ".vault.lvault.lvault-tmp-4242-0abcdef0-7.tmp"
OTHER_TARGET = ".backup.lvault.lvault-tmp-17-00000001-0.tmp"


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "vault.lvault"


@pytest.fixture
def no_hard_links(monkeypatch: pytest.MonkeyPatch) -> None:
    """As on FAT32, exFAT, and some network shares."""

    def refuse(*_: object) -> None:
        raise OSError(errno.EXDEV, "synthetic")

    monkeypatch.setattr(os, "link", refuse)


@pytest.fixture(params=["linked", "copied"])
def _either_way(request: pytest.FixtureRequest) -> None:
    if request.param == "copied":
        request.getfixturevalue("no_hard_links")


either_way = pytest.mark.usefixtures("_either_way")


@either_way
def test_published_files_load_and_leave_no_temporaries(path: Path) -> None:
    first, second = path.with_name("first.lvault"), path.with_name("second.lvault")
    with VaultStore.create(path, fixture().snapshot) as store:
        assert files(path.parent) == ["vault.lvault"]
        store.backup_to(first)
        store.backup_to(second)
        stored = store.load()
    assert files(path.parent) == ["first.lvault", "second.lvault", "vault.lvault"]
    assert first.read_bytes() == second.read_bytes()
    with VaultStore.open_untrusted_snapshot(first) as copy:
        assert copy.load() == stored == load(path)
    UnlockedVault.unlock(stored, PASSPHRASE).verify_all(stored)
    assert stale_temporaries(path.parent, 0) == []
    if not WINDOWS:
        assert {file.stat().st_mode & 0o777 for file in path.parent.iterdir()} == {0o600}


@either_way
def test_existing_destinations_are_refused_unchanged(path: Path) -> None:
    occupied = path.with_name("occupied.lvault")
    occupied.write_bytes(b"synthetic unrelated file")
    with VaultStore.create(path, fixture().snapshot) as store:
        original = path.read_bytes()
        for target in (path, occupied):
            with fails(EXISTS):
                VaultStore.create(target, fixture().snapshot)
            with fails(EXISTS):
                store.backup_to(target)
    assert path.read_bytes() == original
    assert occupied.read_bytes() == b"synthetic unrelated file"
    assert files(path.parent) == ["occupied.lvault", "vault.lvault"]


@either_way
def test_failed_parent_flush_removes_the_published_file(
    path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing(_: Path) -> None:
        raise OSError("synthetic")

    backup = path.with_name("backup.lvault")
    with monkeypatch.context() as patch:
        patch.setattr(store_files, "sync_directory", failing)
        with fails(IO, IoKind.OTHER):
            VaultStore.create(path, fixture().snapshot)
    assert files(path.parent) == []
    with VaultStore.create(path, fixture().snapshot) as store:
        with monkeypatch.context() as patch:
            patch.setattr(store_files, "sync_directory", failing)
            with fails(IO, IoKind.OTHER):
                store.backup_to(backup)
        assert files(path.parent) == ["vault.lvault"]
        store.backup_to(backup)
        with VaultStore.open_untrusted_snapshot(backup) as copy:
            assert copy.load() == store.load()


@either_way
def test_publishing_never_replaces_an_existing_destination(tmp_path: Path) -> None:
    temp, occupied = tmp_path / "temp.bin", tmp_path / "occupied.bin"
    temp.write_bytes(b"synthetic new contents")
    occupied.write_bytes(b"synthetic unrelated file")
    with fails(EXISTS), translated():
        publish_new(temp, occupied)
    publish_new(temp, tmp_path / "fresh.bin")
    assert (tmp_path / "fresh.bin").read_bytes() == b"synthetic new contents"
    # A refused publish removes the temporary file.
    with fails(EXISTS), TempFile(occupied) as staged:
        staged.publish(occupied)
    assert files(tmp_path) == ["fresh.bin", "occupied.bin", "temp.bin"]
    assert occupied.read_bytes() == b"synthetic unrelated file"


def test_only_link_support_failures_fall_back(tmp_path: Path) -> None:
    absent, present = tmp_path / "absent", tmp_path / "present"
    present.touch()
    assert not links_unsupported(FileExistsError(errno.EEXIST, "x"), absent)
    assert links_unsupported(OSError(errno.ENOSYS, "x"), absent)
    assert not links_unsupported(OSError(errno.EINVAL, "x"), absent)
    if WINDOWS:
        fallback, never = (1, 17, 50), (183, 112)

        def error(code: int) -> OSError:
            return OSError(None, "x", None, code)

        # Access denied falls back only while the destination is absent.
        assert links_unsupported(error(5), absent)
        assert not links_unsupported(error(5), present)
    else:
        fallback, never = (1, 18, 31), (17, 28)

        def error(code: int) -> OSError:
            return OSError(code, "x")

        assert links_unsupported(error(errno.EOPNOTSUPP), absent)
        assert not links_unsupported(error(errno.EACCES), absent)
    assert all(links_unsupported(error(code), absent) for code in fallback)
    assert not any(links_unsupported(error(code), absent) for code in never)


def test_copy_fallback_never_replaces_and_cleans_up(tmp_path: Path) -> None:
    temp, copy, other = tmp_path / "temp", tmp_path / "copy", tmp_path / "other"
    data = bytes(i % 251 for i in range(200_000))
    temp.write_bytes(data)
    copy_new(temp, copy)
    assert copy.read_bytes() == data
    assert same_contents(temp, copy)

    copy.write_bytes(b"synthetic unrelated file")
    with pytest.raises(FileExistsError):
        copy_new(temp, copy)
    assert copy.read_bytes() == b"synthetic unrelated file"
    # A failure after the destination was created removes it.
    with pytest.raises(FileNotFoundError):
        copy_new(tmp_path / "missing", other)
    assert not other.exists()
    # Differing contents of equal length, and a shorter file, are detected.
    for changed in (data[:150_000] + b"\xff" + data[150_001:], data[:1000]):
        other.write_bytes(changed)
        assert not same_contents(temp, other)


def test_interrupted_copy_is_rejected_as_not_a_vault(path: Path) -> None:
    VaultStore.create(path, fixture().snapshot).close()
    data = path.read_bytes()
    openers = (VaultStore.open, VaultStore.open_untrusted_snapshot)

    # A crash after the body was copied and before the header was written
    # leaves a full-length file that starts with zero bytes.
    partial = path.with_name("partial.lvault")
    with create_owner_only(partial) as target, path.open("rb") as source:
        assert copy_body(source, target) == data[:100]
    assert partial.read_bytes() == bytes(100) + data[100:]
    short = path.with_name("short.lvault")
    short.write_bytes(bytes(100) + data[100 : len(data) // 2])
    for file in (partial, short):
        for opener in openers:
            with fails(StorageErrorKind.WRONG_FORMAT):
                opener(file)
    # A crash right after the exclusive create leaves an empty file.
    empty = path.with_name("empty.lvault")
    create_owner_only(empty).close()
    for opener in openers:
        with fails(StorageErrorKind.FORMAT, FormatError(FormatErrorKind.TRUNCATED)):
            opener(empty)


def test_failed_load_back_removes_the_published_vault(path: Path) -> None:
    snapshot = fixture().snapshot
    VaultStore.create(path, snapshot).close()
    VaultStore._open_published_or_remove(path, snapshot).close()
    assert path.exists()
    # As if the published file did not hold the snapshot.
    with fails(StorageErrorKind.FORMAT, FormatError(FormatErrorKind.INVALID_SNAPSHOT)):
        VaultStore._open_published_or_remove(path, replace(snapshot, records=()))
    assert files(path.parent) == []


def test_a_header_is_not_read_while_a_transaction_is_open(path: Path) -> None:
    """On Unix that would silently drop the transaction's locks."""
    path.write_bytes(b"synthetic header")
    results: queue.Queue[bytes] = queue.Queue()
    reader = threading.Thread(target=lambda: results.put(read_header(path)[0]))
    with transaction_gate():
        reader.start()
        with pytest.raises(queue.Empty):
            results.get(timeout=0.2)
    assert results.get(timeout=30) == b"synthetic header"
    reader.join()


def waits_for_header_read[T](
    operation: Callable[[], T], during: Callable[[], None] = lambda: None
) -> T:
    """Run ``operation`` in another thread during a header read, and require
    that it finishes only afterwards."""
    results: queue.Queue[T] = queue.Queue()
    worker = threading.Thread(target=lambda: results.put(operation()))
    with header_gate.exclusive():
        worker.start()
        with pytest.raises(queue.Empty):
            results.get(timeout=0.5)
        during()
    result = results.get(timeout=30)
    worker.join()
    return result


def test_no_transaction_starts_while_a_header_is_read(path: Path) -> None:
    copy = path.with_name("copy.lvault")

    def staged_copy_is_empty() -> None:
        # A backup also reads the header of its copy, so waiting alone would
        # not show that the copy itself waits.
        assert [file.stat().st_size for file in path.parent.glob("*.tmp")] == [0]

    with VaultStore.create(path, fixture().snapshot) as store:
        base = waits_for_header_read(store.load)
        waits_for_header_read(lambda: store.commit(base, replace(base, records=base.records)))
        with closing(open_connection(path)) as conn:
            waits_for_header_read(lambda: vault_store.verify_schema(conn))
        waits_for_header_read(lambda: store.backup_to(copy), staged_copy_is_empty)
    assert copy.exists()


@pytest.mark.parametrize("repaired", [True, False])
def test_a_header_that_does_not_match_yet_is_read_again(
    path: Path, monkeypatch: pytest.MonkeyPatch, repaired: bool
) -> None:
    """Another process may be caught halfway through a commit."""
    VaultStore.create(path, fixture().snapshot).close()
    whole = path.read_bytes()
    other = path.with_name("other.lvault")
    pauses = 0

    def pause() -> None:
        nonlocal pauses
        pauses += 1
        if repaired and pauses == 2:
            other.write_bytes(whole)

    monkeypatch.setattr(vault_store, "_pause_before_retry", pause)
    with closing(open_connection(path)) as conn:
        # ``verify`` reads the header through its own path, so the connection
        # can stay on the good file. The check before SQLite opens the file
        # repeats as well.
        for check in (
            lambda: vault_store.verify(conn, other),
            lambda: VaultStore.open(other).close(),
        ):
            pauses = 0
            other.write_bytes(whole[:-4096])
            if repaired:
                check()
            else:
                with fails(StorageErrorKind.FORMAT, FormatError(FormatErrorKind.INVALID_SNAPSHOT)):
                    check()
            assert pauses == 2


@pytest.mark.parametrize("target", ["vault.lvault", "a", "my.vault-2024.lvault", "x.lvault-tmp-1"])
def test_generated_names_parse_back(target: str) -> None:
    name = temp_name(target, 4242, 0x0ABCDEF0, 7)
    assert parse_temp_name(name) == (target, False)
    assert parse_temp_name(name + "-journal") == (target, True)
    assert temp_name("v", 1, 0, 0) == ".v.lvault-tmp-1-00000000-0.tmp"


@pytest.mark.parametrize(
    "name",
    [
        "vault.lvault",
        "vault.lvault-journal",
        ".vault.lvault.4242-0abcdef0-7.tmp",
        ".vault.lvault.lvault-tmp-4242-0abcdef0-7",
        ".vault.lvault.lvault-tmp-4242-0ABCDEF0-7.tmp",
        ".vault.lvault.lvault-tmp-4242-abcdef0-7.tmp",
        ".vault.lvault.lvault-tmp-4242-0abcdef00-7.tmp",
        ".vault.lvault.lvault-tmp--0abcdef0-7.tmp",
        ".vault.lvault.lvault-tmp-42x2-0abcdef0-7.tmp",
        ".vault.lvault.lvault-tmp-4242-0abcdef0-.tmp",
        ".vault.lvault.lvault-tmp-4242-0abcdef0-7.tmp-wal",
        ".vault.lvault.lvault-tmp-4242-0abcdef0-7.tmp.bak",
        ".vault.lvault.lvault-tmp-4242-0abcdef0-7.tmp\n",
        "vault.lvault.lvault-tmp-4242-0abcdef0-7.tmp",
        "..lvault-tmp-4242-0abcdef0-7.tmp",
        ".vault.lvault-tmp-4242-0abcdef0-7.tmp.tmp",
        "",
    ],
)
def test_other_names_never_parse(name: str) -> None:
    assert parse_temp_name(name) is None


def age(path: Path) -> None:
    """Date a file two hours back."""
    then = time.time() - 2 * 60 * 60
    os.utime(path, (then, then))


def old_file(path: Path) -> Path:
    path.write_bytes(b"synthetic leftover")
    age(path)
    return path


def test_only_old_regular_files_with_the_exact_pattern_are_listed(tmp_path: Path) -> None:
    leftover = old_file(tmp_path / LEFTOVER)
    journal = old_file(tmp_path / f"{LEFTOVER}-journal")
    other = old_file(tmp_path / OTHER_TARGET)
    for name in ("vault.lvault", ".vault.lvault.4242-0abcdef0-7.tmp", f"{LEFTOVER}.bak", "a.tmp"):
        old_file(tmp_path / name)
    # A recent leftover, and a directory with a matching name.
    (tmp_path / LEFTOVER.replace("-7.", "-8.")).write_bytes(b"synthetic recent leftover")
    (tmp_path / LEFTOVER.replace("-7.", "-9.")).mkdir()
    assert stale_temporaries(tmp_path) == [other, leftover, journal]
    # Scoped to one vault path, which no longer needs to exist.
    (tmp_path / "vault.lvault").unlink()
    assert stale_temporaries(tmp_path / "vault.lvault") == [leftover, journal]
    with fails(StorageErrorKind.NOT_FOUND):
        stale_temporaries(tmp_path / "missing" / "x", 0)


def test_removal_repeats_every_check(tmp_path: Path) -> None:
    unrelated = old_file(tmp_path / "vault.lvault")
    directory = tmp_path / OTHER_TARGET
    directory.mkdir()
    for refused in (unrelated, directory):
        with fails(IO, IoKind.INVALID_INPUT):
            remove_stale_temporary(refused, 0)
        assert refused.exists()
    leftover = tmp_path / LEFTOVER
    leftover.write_bytes(b"synthetic recent leftover")
    with fails(StorageErrorKind.BUSY):
        remove_stale_temporary(leftover)
    age(leftover)
    remove_stale_temporary(leftover)
    assert not leftover.exists()
    with fails(StorageErrorKind.NOT_FOUND):
        remove_stale_temporary(leftover, 0)


def test_crash_leftovers_are_listed_and_removable(path: Path) -> None:
    # As if the process died before the clean-up ran.
    leftover = TempFile(path).path
    journal = leftover.with_name(leftover.name + "-journal")
    journal.write_bytes(b"synthetic journal")
    assert re.fullmatch(r"\.vault\.lvault\.lvault-tmp-.*\.tmp", leftover.name)
    both = [leftover, journal]
    assert stale_temporaries(path.parent, 0) == both
    assert stale_temporaries(path, 0) == both
    assert stale_temporaries(path.with_name("other.lvault"), 0) == []
    assert stale_temporaries(path.parent, STALE_TEMPORARY_MIN_AGE) == []
    for file in both:
        remove_stale_temporary(file, 0)
    assert files(path.parent) == []


@pytest.mark.skipif(not WINDOWS, reason="only Windows can tell")
def test_open_temporaries_are_in_use_on_windows(tmp_path: Path) -> None:
    leftover = old_file(tmp_path / LEFTOVER)
    with leftover.open("rb"):
        assert stale_temporaries(tmp_path, 0) == []
        with fails(StorageErrorKind.BUSY):
            remove_stale_temporary(leftover, 0)
    # A SQLite connection, as during a create, holds it open too.
    with closing(sqlite3.connect(leftover)), fails(StorageErrorKind.BUSY):
        remove_stale_temporary(leftover, 0)
    remove_stale_temporary(leftover, 0)


@pytest.mark.skipif(WINDOWS, reason="creating links needs a privilege on Windows")
def test_links_are_never_listed_or_removed(tmp_path: Path) -> None:
    target = old_file(tmp_path / "vault.lvault")
    link = tmp_path / LEFTOVER
    link.symlink_to(target)
    assert stale_temporaries(tmp_path, 0) == []
    with fails(IO, IoKind.INVALID_INPUT):
        remove_stale_temporary(link, 0)
    assert target.exists()
    assert link.is_symlink()


def test_temporary_names_are_refused_as_destinations(path: Path) -> None:
    """So the clean-up can never match a vault."""
    with VaultStore.create(path, fixture().snapshot) as store:
        for name in (LEFTOVER, OTHER_TARGET, ".x.lvault-tmp-1-00000000-0.tmp"):
            target = path.with_name(name)
            assert has_reserved_suffix(target)
            with fails(StorageErrorKind.RESERVED_NAME):
                VaultStore.create(target, fixture().snapshot)
            with fails(StorageErrorKind.RESERVED_NAME):
                store.backup_to(target)
    assert files(path.parent) == ["vault.lvault"]
    assert not has_reserved_suffix(path.with_name("vault.tmp"))
    assert not has_reserved_suffix(path.with_name(".vault.lvault.4242-0abcdef0-7.tmp"))


def test_parses_broad_read_entries() -> None:
    for sddl, expected in (
        ("D:PAI(A;;FA;;;S-1-5-21-1-2-3-1001)(A;;FA;;;SY)(A;;FA;;;BA)", []),
        ("D:AI(A;ID;0x1200a9;;;BU)(A;ID;FA;;;SY)", ["BUILTIN\\Users"]),
        (
            "D:(A;;GR;;;AU)(A;;FR;;;S-1-1-0)(A;;CCSW;;;WD)",
            ["Everyone", "Authenticated Users"],
        ),
        # Write-only, deny, and inherit-only entries grant no read here.
        ("D:(A;;0x100116;;;WD)(D;;FA;;;BU)(A;OICIIO;FA;;;AU)S:(AU;SA;FA;;;WD)", []),
        ("O:SYG:SY", None),
        ("D:(A;;FA", None),
    ):
        assert broad_readers(sddl) == expected


@pytest.mark.skipif(WINDOWS, reason="Unix modes")
def test_unix_check_reports_group_or_other_access(path: Path) -> None:
    VaultStore.create(path, fixture().snapshot).close()
    assert broad_access_warning(path) is None
    path.chmod(0o644)
    warning = broad_access_warning(path)
    assert warning == "group or other users have access (mode 0644); expected 0600"


if sys.platform == "win32":
    from lorexisvault.utilities.windows import file_dacl

    SYSTEM = Path(os.environ["SYSTEMROOT"]) / "System32"

    def icacls(*arguments: object) -> None:
        command = [str(SYSTEM / "icacls.exe"), *map(str, arguments)]
        subprocess.run(command, check=True, capture_output=True)

    @either_way
    def test_vault_files_inherit_the_directory_acl_unchanged(path: Path) -> None:
        """Storage widens nothing beyond what any new file here inherits."""
        backup, control = path.with_name("backup.lvault"), path.with_name("control.bin")
        with VaultStore.create(path, fixture().snapshot) as store:
            store.backup_to(backup)
        control.write_bytes(b"synthetic control file")
        for file in (path, backup):
            assert file_dacl(file) == file_dacl(control)
            assert broad_access_warning(file) == broad_access_warning(control)

    def test_private_directory_yields_a_private_vault(tmp_path: Path) -> None:
        private = tmp_path / "private"
        private.mkdir()
        # Newer Python versions give temporary folders explicit entries, which
        # the folder gets as its own. Replace them with inherited ones first.
        icacls(private, "/reset")
        whoami = [str(SYSTEM / "whoami.exe"), "/user", "/fo", "csv", "/nh"]
        output = subprocess.run(whoami, check=True, capture_output=True, text=True).stdout
        sid = output.strip().rpartition(",")[2].strip('"')
        assert sid.startswith("S-1-")
        icacls(private, "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F")
        path = private / "vault.lvault"
        VaultStore.create(path, fixture().snapshot).close()
        # SDDL writes the built-in Administrator, which hosted runners use, by
        # its alias rather than its full SID.
        owner = "LA" if sid.endswith("-500") else sid
        assert file_dacl(path) == f"D:AI(A;ID;FA;;;{owner})"
        assert broad_access_warning(path) is None

        icacls(path, "/grant", "*S-1-1-0:(R)")
        assert broad_access_warning(path) == "readable by Everyone"
        icacls(path, "/grant", "*S-1-5-32-545:(RX)")
        assert broad_access_warning(path) == "readable by Everyone, BUILTIN\\Users"
        # Write-only access is not read access.
        icacls(path, "/remove:g", "*S-1-1-0", "*S-1-5-32-545")
        icacls(path, "/grant", "*S-1-5-11:(W)")
        assert broad_access_warning(path) is None
        icacls(private, "/reset", "/t", "/q")
        with fails(StorageErrorKind.NOT_FOUND):
            broad_access_warning(tmp_path / "missing.lvault")


def test_execute_helper_is_a_foreign_writer(path: Path) -> None:
    """A change by another program is a conflict, not an overwrite."""
    with VaultStore.create(path, fixture().snapshot) as store:
        base = store.load()
        execute(path, "DELETE FROM vault_record")
        with fails(StorageErrorKind.CONFLICT):
            store.commit(base, base)
