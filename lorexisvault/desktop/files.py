"""The kinds of file the application asks for, and where it may write.

The chosen paths stay in this process; the interface sees only their names.
"""

import enum
from pathlib import Path
from typing import Protocol

from lorexisvault.application import AppError, ErrorCode


class FileKind(enum.Enum):
    VAULT = ("LorexisVault vault", ("lvault",))
    # Recovery packages are age files.
    RECOVERY = ("LorexisVault recovery package", ("lvrecovery", "age"))

    def __init__(self, label: str, extensions: tuple[str, ...]) -> None:
        self.label = label
        self.extensions = extensions
        """Offered when opening. New files get the first one."""


class Dialogs(Protocol):
    """Native file dialogs. Each call waits until the user has answered, and
    ``None`` means that they cancelled."""

    def open(self, kind: FileKind, title: str) -> Path | None:
        """Ask for an existing file."""

    def save(self, kind: FileKind, title: str, name: str) -> Path | None:
        """Ask where to write a new file, suggesting ``name``."""


def destination(path: Path, kind: FileKind) -> Path:
    """Add the usual extension if the user typed none, and refuse a file that
    exists. Nothing is ever overwritten, even if the dialog offered to."""
    stem, dot, extension = path.name.rpartition(".")
    if not (stem and dot and extension):
        name = path.name if dot and stem else f"{path.name}."
        path = path.with_name(f"{name}{kind.extensions[0]}")
    try:
        path.lstat()  # Also finds a link whose target is missing.
    except FileNotFoundError:
        return path
    except OSError:
        raise AppError(ErrorCode.IO) from None
    raise AppError(ErrorCode.ALREADY_EXISTS)
