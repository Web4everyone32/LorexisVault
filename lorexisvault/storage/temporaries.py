"""Names of temporary files and the cleanup of leftovers after a crash.

New files are staged in a sibling named
``.<name>.lvault-tmp-<pid>-<nanos>-<counter>.tmp``, where ``<name>`` is the
destination's file name, ``<pid>`` and ``<counter>`` are decimal, and
``<nanos>`` is exactly eight lowercase hexadecimal digits. SQLite may add a
``-journal`` sidecar to that name. Both are removed when the call ends, but a
crash or a killed process can leave them behind.

Nothing here runs automatically. A caller such as a ``doctor`` command lists
leftovers and removes them on request.
"""

import re
import stat
import sys
import time
from pathlib import Path
from typing import NamedTuple

from lorexisvault.utilities.errors import IoKind

from .errors import StorageError, StorageErrorKind, io_failure, translated

if sys.platform == "win32":
    from lorexisvault.utilities.windows import is_open_anywhere

STALE_TEMPORARY_MIN_AGE = 60 * 60.0
"""The default minimum age in seconds before a temporary file counts as stale.

A temporary file is not locked during the whole of a create or backup: between
closing the staged database and publishing it, the file is only read. A slow
volume can stretch that window to minutes, so the default leaves ample margin.
"""

_PATTERN = re.compile(
    r"\.(?P<target>.+)\.lvault-tmp-[0-9]{1,20}-[0-9a-f]{8}-[0-9]{1,20}\.tmp(?P<journal>-journal)?",
    re.DOTALL,
)


class TempName(NamedTuple):
    """The destination a temporary file was staged for."""

    target: str
    journal: bool


def temp_name(target: str, pid: int, nanos: int, count: int) -> str:
    return f".{target}.lvault-tmp-{pid}-{nanos:08x}-{count}.tmp"


def parse_temp_name(name: str) -> TempName | None:
    """Parse a file name against the exact temporary pattern."""
    match = _PATTERN.fullmatch(name)
    return TempName(match["target"], match["journal"] is not None) if match else None


@translated()
def stale_temporaries(path: Path, min_age: float = STALE_TEMPORARY_MIN_AGE) -> list[Path]:
    """List leftover temporary files.

    If ``path`` is a directory, every leftover in it is listed. Otherwise it
    is taken as a vault or backup path, which need not exist, and only the
    leftovers staged for that name are listed. A file is listed only if its
    name matches the exact pattern, it is a regular file and not a link, it
    was last modified at least ``min_age`` seconds ago, and, on Windows, no
    process has it open. The result is advisory: a file can change before any
    later action on it.
    """
    is_dir = path.is_dir()
    if not is_dir and not path.name:
        raise io_failure(IoKind.INVALID_INPUT)
    found = []
    for entry in (path if is_dir else path.parent).iterdir():
        parsed = parse_temp_name(entry.name)
        if parsed is None or not (is_dir or parsed.target == path.name):
            continue
        try:
            if _is_stale(entry, min_age):
                found.append(entry)
        except FileNotFoundError:
            # A concurrent create or backup may remove its file at any moment.
            continue
    return sorted(found)


@translated()
def remove_stale_temporary(path: Path, min_age: float = STALE_TEMPORARY_MIN_AGE) -> None:
    """Remove one leftover reported by :func:`stale_temporaries`.

    Its checks are repeated immediately before removal, which narrows but
    cannot close the window in which another process could replace the file.
    A temporary file and its journal are removed separately.
    """
    if parse_temp_name(path.name) is None or not stat.S_ISREG(path.lstat().st_mode):
        raise io_failure(IoKind.INVALID_INPUT)
    if not _is_stale(path, min_age):
        raise StorageError(StorageErrorKind.BUSY)
    path.unlink()


def _is_stale(path: Path, min_age: float) -> bool:
    status = path.lstat()
    # A modification time in the future counts as recent.
    age = max(time.time() - status.st_mtime, 0)
    return stat.S_ISREG(status.st_mode) and age >= min_age and not _in_use(path)


def _in_use(path: Path) -> bool:
    if sys.platform == "win32":
        return is_open_anywhere(path)
    else:  # noqa: RET505 - Type checkers evaluate one branch per platform.
        # Unix offers no safe, lock-neutral way to see whether another process
        # has a file open: probing SQLite's POSIX locks from this process could
        # release locks that it holds on the same file. Only the age applies.
        return False
