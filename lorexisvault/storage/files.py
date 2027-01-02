"""Header reads, temporary siblings, and publishing without replacement."""

import errno
import itertools
import os
import shutil
import stat
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import BinaryIO

from lorexisvault.utilities.errors import IoKind
from lorexisvault.utilities.locks import SharedLock
from lorexisvault.vault_format import FormatErrorKind

from .errors import StorageError, StorageErrorKind, format_failure, io_failure
from .temporaries import parse_temp_name, temp_name

SQLITE_HEADER_BYTES = 100
_COMPARE_CHUNK = 64 * 1024
_TEMP_ATTEMPTS = 16
_counter = itertools.count()

header_gate = SharedLock()
"""Keeps this process's own file handles away from its SQLite locks.

On Unix, closing any handle to a file drops every POSIX lock the process holds
on that file, including the locks of SQLite connections in other threads.
Transactions hold this gate shared, and :func:`read_header` holds it
exclusively, so a header is never read while a transaction is open. Never take
it twice in one thread.
"""


def sidecar(path: Path, suffix: str) -> Path:
    return path.with_name(path.name + suffix)


def exists(path: Path) -> bool:
    """Whether anything, including a dangling link, has this name."""
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def has_reserved_suffix(path: Path) -> bool:
    """Whether a new file may not have this name.

    A file named like a SQLite sidecar next to a database of the stem's name
    would be treated as that database's journal or log and deleted or rejected
    when it is next opened. Temporary names are reserved as well, so the
    cleanup of leftovers can never match a vault.
    """
    # Windows drops trailing dots and spaces when it creates a file, and a
    # colon names an alternate data stream, so judge the name the file system
    # would use. Applying the same rule everywhere is only stricter.
    name = path.name.lower()
    if ":" in name:
        return True
    name = name.rstrip(". ")
    return name.endswith(("-journal", "-wal", "-shm")) or parse_temp_name(name) is not None


def refuse_existing(path: Path) -> None:
    """Refuse a destination that exists or has a journal that SQLite could
    later apply to a new file at that path."""
    if has_reserved_suffix(path):
        raise StorageError(StorageErrorKind.RESERVED_NAME)
    if not path.name:
        raise io_failure(IoKind.INVALID_INPUT)
    candidates = (path, *(sidecar(path, suffix) for suffix in ("-journal", "-wal", "-shm")))
    if any(map(exists, candidates)):
        raise StorageError(StorageErrorKind.ALREADY_EXISTS)


def refuse_wal_sidecars(path: Path) -> None:
    if any(exists(sidecar(path, suffix)) for suffix in ("-wal", "-shm")):
        raise StorageError(StorageErrorKind.UNEXPECTED_SIDECAR)


def read_header(path: Path) -> tuple[bytes, int]:
    """Read the first 100 bytes and the length from one handle.

    A short file yields a shorter header. The caller must not hold a
    transaction; see :data:`header_gate`.
    """
    with header_gate.exclusive():
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        try:
            status = os.fstat(descriptor)
            if not stat.S_ISREG(status.st_mode):
                raise StorageError(StorageErrorKind.WRONG_FORMAT)
            return os.read(descriptor, SQLITE_HEADER_BYTES), status.st_size
        finally:
            os.close(descriptor)


def check_rollback_header(header: bytes) -> None:
    """Reject WAL-mode headers before SQLite opens the file, because a
    read-write WAL open creates sidecars and can change the file."""
    if len(header) < SQLITE_HEADER_BYTES:
        raise format_failure(FormatErrorKind.TRUNCATED)
    if not header.startswith(b"SQLite format 3\0"):
        raise StorageError(StorageErrorKind.WRONG_FORMAT)
    if header[18:20] != b"\1\1":
        raise format_failure(FormatErrorKind.INVALID_SNAPSHOT)


def create_owner_only(path: Path) -> BinaryIO:
    """Create a new file and never open an existing one.

    On Unix the file is readable and writable only by its owner from the
    moment it exists; SQLite gives its journal the same permissions, and a
    hard link keeps them. On Windows the file inherits the access control list
    of its directory.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    return os.fdopen(os.open(path, flags, 0o600), "wb")


class TempFile:
    """A temporary sibling that is removed, with its journal, on exit."""

    def __init__(self, target: Path) -> None:
        for _ in range(_TEMP_ATTEMPTS):
            nanos = time.time_ns() % 1_000_000_000
            name = temp_name(target.name, os.getpid(), nanos, next(_counter))
            path = target.with_name(name)
            if exists(sidecar(path, "-journal")):
                continue
            with suppress(FileExistsError):
                create_owner_only(path).close()
                self.path = path
                return
        raise StorageError(StorageErrorKind.ALREADY_EXISTS)

    def __enter__(self) -> "TempFile":
        return self

    def __exit__(self, *_: object) -> None:
        for path in (sidecar(self.path, "-journal"), self.path):
            with suppress(OSError):
                path.unlink()

    def seal(self) -> None:
        """Require a closed, journal-free file and flush it."""
        if exists(sidecar(self.path, "-journal")):
            raise io_failure(IoKind.OTHER)
        with self.path.open("r+b") as file:
            os.fsync(file.fileno())

    def publish(self, target: Path) -> None:
        """Make the file available at ``target`` without replacing anything."""
        refuse_existing(target)
        publish_new(self.path, target)


def links_unsupported(error: OSError, destination: Path) -> bool:
    """Whether a failed hard link means that the file system cannot link.

    An existing destination or any other failure does not.
    """
    if isinstance(error, FileExistsError):
        return False
    if sys.platform == "win32" and error.winerror is not None:
        # ERROR_INVALID_FUNCTION, ERROR_NOT_SAME_DEVICE, ERROR_NOT_SUPPORTED.
        # FAT volumes and some redirectors report ERROR_ACCESS_DENIED instead,
        # which is only taken as such while the destination is still absent.
        if error.winerror == 5:
            with suppress(OSError):
                return not exists(destination)
        return error.winerror in (1, 17, 50)
    return error.errno in {
        errno.EPERM,
        errno.EXDEV,
        errno.EMLINK,
        errno.ENOSYS,
        errno.EOPNOTSUPP,
        errno.ENOTSUP,
    }


def publish_new(
    temp: Path,
    destination: Path,
    may_copy: Callable[[OSError, Path], bool] = links_unsupported,
) -> None:
    """Link or copy ``temp`` to a new ``destination`` and flush its directory.

    A hard link is tried first. If ``may_copy`` accepts its failure, by default
    only when the file system does not support links, the
    bytes are copied into a newly created destination, flushed, and read back
    for comparison. If flushing the directory fails, the destination is
    removed again, provided it is still the file this call published. Nobody
    else has been told about the new path yet, so nobody else can rely on it.
    """
    identity = _identity(temp.stat())
    try:
        os.link(temp, destination)
    except OSError as error:
        if not may_copy(error, destination):
            raise
        identity = copy_new(temp, destination)
    try:
        sync_directory(destination.parent)
    except OSError:
        if _is_published(temp, destination, identity):
            with suppress(OSError):
                destination.unlink()
        raise


def _identity(status: os.stat_result) -> tuple[int, int]:
    return status.st_dev, status.st_ino


def _is_published(temp: Path, destination: Path, identity: tuple[int, int]) -> bool:
    """Whether ``destination`` is still the file that was published.

    File identities are not reliable on every Windows file system, so there
    the contents are compared instead.
    """
    try:
        status = destination.lstat()
        if not stat.S_ISREG(status.st_mode):
            return False
        if sys.platform == "win32":
            return same_contents(temp, destination)
        else:  # noqa: RET505 - Type checkers evaluate one branch per platform.
            return _identity(status) == identity
    except OSError:
        return False


def copy_new(temp: Path, destination: Path) -> tuple[int, int]:
    """Copy ``temp`` into a destination that this call creates and compare it.

    The destination is removed on any failure. No portable rename refuses to
    replace an existing file, so the copy is written in place. The SQLite
    header is written last: until then the file starts with zero bytes or is
    shorter than a header, and an interrupted copy is rejected instead of
    being read as a vault.
    """
    file = create_owner_only(destination)
    try:
        with file:
            identity = _identity(os.fstat(file.fileno()))
            with temp.open("rb") as source:
                header = copy_body(source, file)
            file.seek(0)
            file.write(header)
            _flush(file)
        if not same_contents(temp, destination):
            raise io_failure(IoKind.INVALID_DATA)
    except BaseException:
        with suppress(OSError):
            destination.unlink()
        raise
    return identity


def copy_body(source: BinaryIO, file: BinaryIO) -> bytes:
    """Copy and flush everything after the SQLite header, and return it."""
    header = source.read(SQLITE_HEADER_BYTES)
    file.seek(len(header))
    shutil.copyfileobj(source, file, 1 << 20)
    _flush(file)
    return header


def _flush(file: BinaryIO) -> None:
    file.flush()
    os.fsync(file.fileno())


def same_contents(first: Path, second: Path) -> bool:
    """Compare two files byte for byte in bounded chunks."""
    with first.open("rb") as a, second.open("rb") as b:
        if os.fstat(a.fileno()).st_size != os.fstat(b.fileno()).st_size:
            return False
        while True:
            chunk = a.read(_COMPARE_CHUNK)
            if chunk != b.read(_COMPARE_CHUNK):
                return False
            if not chunk:
                return True


def sync_directory(directory: Path) -> None:
    """Flush a directory entry to stable storage, where that is possible.

    Windows offers no such call. NTFS journals the new entry; on FAT and exFAT
    it may reach the disk later, although the file contents were flushed.
    """
    if sys.platform != "win32":
        descriptor = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


@contextmanager
def transaction_gate() -> Iterator[None]:
    """Held for as long as a transaction may own a SQLite lock."""
    with header_gate.shared():
        yield
