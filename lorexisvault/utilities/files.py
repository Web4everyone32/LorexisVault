"""Atomic replacement of small private files."""

import contextlib
import os
import sys
from collections.abc import Callable
from pathlib import Path

_TEMP_ATTEMPTS = 16


def replace_file(path: Path, data: bytes, temp_name: Callable[[int], str]) -> None:
    """Write a new file next to ``path``, flush it, and rename it over ``path``.

    ``temp_name`` names the attempt-th new file. A name that exists belongs to
    someone else: it is left alone and the next one is tried. If a later step
    fails, the new file is removed. Raises ``OSError``.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    attempt = 0
    while True:
        temp = path.parent / temp_name(attempt)
        try:
            descriptor = os.open(temp, flags, 0o600)
            break
        except FileExistsError:
            attempt += 1
            if attempt == _TEMP_ATTEMPTS:
                raise
    try:
        with os.fdopen(descriptor, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        temp.replace(path)
    except OSError:
        with contextlib.suppress(OSError):
            temp.unlink()
        raise
    if sys.platform != "win32":
        # Persist the rename; a failure here leaves a valid file.
        with contextlib.suppress(OSError):
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
