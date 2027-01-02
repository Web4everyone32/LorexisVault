"""Private working directories, and the clean-up of those left by a crash.

A working directory is named ``.lvault-PPPPPPPP-NNNNNNNN-CCCCCCCC.lvtmp``,
where each group is exactly eight lowercase hexadecimal digits: the process
identifier, the sub-second clock in nanoseconds, and a counter. It is created
next to the export target or restore destination or, for verification, the
package, and holds only:

- ``snapshot.sqlite``: a snapshot whose records are still encrypted or, during
  decryption, an unauthenticated prefix of one. Its schema, vault identifier,
  salt, Argon2id parameters, and wrapped key need no passphrase to read.
- ``package.age``: an unpublished, possibly incomplete recovery package.
- ``vault.lvault``: a restored vault that has not been published yet, and the
  storage layer's temporary file for it.
- ``-journal`` sidecars of those files.

Every operation removes its own directory. A process that is killed cannot, so
:func:`find_work_dirs` lists leftovers and :func:`remove_work_dir` removes one.
Nothing is deleted automatically, because a directory may belong to an
operation that is still running in another process.
"""

import itertools
import os
import re
import shutil
import sys
import time
from contextlib import suppress
from pathlib import Path

from lorexisvault.storage import parse_temp_name
from lorexisvault.utilities.errors import IoKind, io_kind

from .errors import TransferError, TransferErrorKind

_NAME = re.compile(r"\.lvault-[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{8}\.lvtmp")
_ATTEMPTS = 16
_KNOWN_FILES = {
    "snapshot.sqlite",
    "snapshot.sqlite-journal",
    "package.age",
    "vault.lvault",
    "vault.lvault-journal",
}
_counter = itertools.count()


def work_dir_name(pid: int, nanos: int, count: int) -> str:
    return f".lvault-{pid:08x}-{nanos:08x}-{count & 0xFFFF_FFFF:08x}.lvtmp"


def is_work_dir_name(name: str) -> bool:
    return _NAME.fullmatch(name) is not None


def is_known_file(name: str) -> bool:
    """Whether an operation may leave a file with this name."""
    temporary = parse_temp_name(name)
    return name in _KNOWN_FILES or (temporary is not None and temporary.target == "vault.lvault")


class WorkDir:
    """A private directory next to ``target``, removed with its contents."""

    def __init__(self, target: Path) -> None:
        if not target.name:
            raise TransferError(TransferErrorKind.IO, IoKind.INVALID_INPUT)
        # On Windows, Python gives a directory created with mode 0700 its own
        # access control list. A restored vault would keep that list when it is
        # published, instead of the one of the folder the user chose.
        mode = 0o777 if sys.platform == "win32" else 0o700
        nanos = time.time_ns() % 1_000_000_000
        for _ in range(_ATTEMPTS):
            path = target.with_name(work_dir_name(os.getpid(), nanos, next(_counter)))
            try:
                path.mkdir(mode)
            except FileExistsError:
                continue
            except OSError as error:
                raise TransferError(TransferErrorKind.IO, io_kind(error)) from None
            self.path = path
            return
        raise TransferError(TransferErrorKind.IO, IoKind.ALREADY_EXISTS)

    def __enter__(self) -> "WorkDir":
        return self

    def __exit__(self, *_: object) -> None:
        shutil.rmtree(self.path, ignore_errors=True)

    def file(self, name: str) -> Path:
        assert name in _KNOWN_FILES
        return self.path / name


def find_work_dirs(directory: Path) -> list[Path]:
    """List the working directories left in ``directory``, sorted.

    Links and junctions are not listed, nothing inside is opened, and nothing
    is removed. A listed directory may belong to a running operation, or hold
    files that :func:`remove_work_dir` refuses.
    """
    try:
        with os.scandir(directory) as entries:
            return sorted(
                directory / entry.name
                for entry in entries
                if is_work_dir_name(entry.name)
                and entry.is_dir(follow_symlinks=False)
                and not entry.is_junction()
            )
    except OSError as error:
        raise TransferError(TransferErrorKind.IO, io_kind(error)) from None


def remove_work_dir(path: Path) -> None:
    """Remove one leftover working directory and the files in it.

    It must be a real directory with a matching name that holds only regular
    files with known names; otherwise nothing is removed. Files are removed by
    name, which never follows a link, and the directory only once it is empty.
    Call this only when no export, verification, or restore is running. A
    failure part of the way through can leave some known files removed.
    """
    if not is_work_dir_name(path.name):
        raise TransferError(TransferErrorKind.NOT_A_WORK_DIR)
    try:
        _require_real_directory(path)
        with os.scandir(path) as entries:
            names = []
            for entry in entries:
                if not entry.is_file(follow_symlinks=False) or not is_known_file(entry.name):
                    raise TransferError(TransferErrorKind.NOT_A_WORK_DIR)
                names.append(entry.name)
        # Shorten the window in which the directory could be swapped for a link.
        _require_real_directory(path)
        for name in names:
            with suppress(FileNotFoundError):
                (path / name).unlink()
        # Fails if anything appeared after the listing.
        path.rmdir()
    except OSError as error:
        raise TransferError(TransferErrorKind.IO, io_kind(error)) from None


def _require_real_directory(path: Path) -> None:
    path.lstat()
    if path.is_symlink() or path.is_junction() or not path.is_dir():
        raise TransferError(TransferErrorKind.NOT_A_WORK_DIR)
