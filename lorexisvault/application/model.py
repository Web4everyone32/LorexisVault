"""Values that cross between the service and an interface.

Only :class:`SecretText` carries a secret. Each class has the fields of the
interface's ``contract.ts``, in snake case; :mod:`.wire` converts them.
"""

import enum
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Self

from lorexisvault.crypto import SecretBuffer
from lorexisvault.generator import DEFAULT_GENERATED_LENGTH
from lorexisvault.utilities.text import encode_utf8


class SecretText:
    """A secret string that ``repr`` never shows.

    Python strings cannot be overwritten, so keep one only while it is needed.
    """

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def expose(self) -> str:
        return self._value

    def utf8(self) -> SecretBuffer:
        """The bytes, in a buffer that is overwritten when it is collected.

        Text that is not valid Unicode gives an empty buffer, which no
        passphrase check accepts.
        """
        return SecretBuffer(encode_utf8(self._value) or b"")

    def __repr__(self) -> str:
        return "SecretText(..)"


class SessionPhase(enum.Enum):
    NO_VAULT = "noVault"
    """No vault is selected: show the welcome screen."""
    LOCKED = "locked"
    UNLOCKED = "unlocked"


@dataclass(frozen=True, slots=True)
class VaultRef:
    """A file described for display."""

    name: str
    """The file name without its extension."""
    location: str
    """The containing directory."""

    @classmethod
    def of(cls, path: Path) -> Self:
        # Names that are not valid Unicode are shown with replacements.
        name, location = (
            os.fsencode(part).decode("utf-8", "replace") for part in (path.stem, path.parent)
        )
        return cls(name, location)


@dataclass(frozen=True, slots=True)
class SessionView:
    phase: SessionPhase
    vault: VaultRef | None


class LockReason(enum.Enum):
    """Why a session ended."""

    USER = "user"
    IDLE = "idle"
    SLEEP = "sleep"
    """The computer slept past the idle limit."""
    CHANGED = "changed"
    """Another program changed the passphrase or key, or replaced the file, or
    the changed file could not be read again."""


class EntryKind(enum.Enum):
    """Derived from the stored fields; see "Secure notes" in ADR 0011."""

    LOGIN = "login"
    NOTE = "note"


class View(enum.Enum):
    ALL = "all"
    LOGINS = "logins"
    NOTES = "notes"
    FAVORITES = "favorites"
    TRASH = "trash"


@dataclass(frozen=True, slots=True)
class ListQuery:
    """Which entries to list. Filters combine.

    ``text`` matches title, username, URL, category, and tags without case,
    never a secret.
    """

    view: View = View.ALL
    text: str = ""
    category: str | None = None
    tag: str | None = None


@dataclass(frozen=True, slots=True)
class EntrySummary:
    id: str
    """The record identifier as 32 lowercase hexadecimal digits."""
    kind: EntryKind
    title: str
    username: str
    host: str | None
    """The host of the URL, if it has one."""
    category: str | None
    favorite: bool
    modified: int
    """Unix seconds."""


@dataclass(frozen=True, slots=True)
class NamedCount:
    name: str
    count: int


@dataclass(frozen=True, slots=True)
class EntryList:
    entries: list[EntrySummary]
    """Sorted by title without case, then identifier."""
    categories: list[NamedCount]
    """Over all entries outside the trash, sorted by name, like ``tags``."""
    tags: list[NamedCount]


@dataclass(frozen=True, slots=True)
class ReusedGroup:
    entries: list[EntrySummary]


@dataclass(frozen=True, slots=True)
class Overview:
    """Facts computed from the vault's contents. Nothing here is estimated."""

    logins: int
    notes: int
    favorites: int
    trashed: int
    without_password: list[EntrySummary]
    """Logins outside the trash that have no password."""
    short_passwords: list[EntrySummary]
    """Logins whose password has fewer than 12 characters."""
    reused_passwords: list[ReusedGroup]
    """Groups of logins that share one password."""
    recent: list[EntrySummary]
    """The most recently changed entries, newest first, at most six."""


@dataclass(frozen=True, slots=True)
class CustomFieldView:
    name: str
    hidden: bool
    value: str | None
    """Present only for a field that is not hidden."""


@dataclass(frozen=True, slots=True)
class HistoryView:
    index: int
    """Position for :class:`HistoryRef`; 0 is the newest."""
    replaced_at: int


@dataclass(frozen=True, slots=True)
class EntryDetail:
    """An entry without its secrets."""

    id: str
    kind: EntryKind
    revision: str
    """Identifies these exact contents. Send it back when saving."""
    title: str
    username: str
    url: str
    category: str | None
    tags: list[str]
    favorite: bool
    has_password: bool
    has_notes: bool
    custom_fields: list[CustomFieldView]
    history: list[HistoryView]
    created: int
    modified: int
    trashed_at: int | None
    history_dropped: bool = False
    """Only in the answer to a save: the replaced password did not fit into
    the entry, so it and all former passwords are gone."""


class PlainField(enum.Enum):
    """A field that every entry has."""

    USERNAME = "username"
    URL = "url"
    PASSWORD = "password"
    NOTES = "notes"


@dataclass(frozen=True, slots=True)
class CustomRef:
    """A custom field."""

    name: str


@dataclass(frozen=True, slots=True)
class HistoryRef:
    """A former password.

    Positions shift when the password changes, so ``revision`` names the
    :class:`EntryDetail` that ``index`` was read from.
    """

    index: int
    revision: str


type FieldRef = PlainField | CustomRef | HistoryRef
"""One field of one entry."""

type SecretEdit = SecretText | None
"""What to do with a secret field when saving: store the text, or for ``None``
leave the stored value alone. For a new entry, ``None`` leaves it empty."""


@dataclass(frozen=True, slots=True)
class CustomFieldDraft:
    name: str
    hidden: bool
    value: SecretEdit
    """``None`` refers to the stored field of the same name. It is invalid if
    there is none or if ``hidden`` would change."""


@dataclass(frozen=True, slots=True, kw_only=True)
class EntryDraft:
    """The complete desired state of an entry."""

    id: str | None = None
    """``None`` creates an entry."""
    revision: str | None = None
    """The revision being edited; required with ``id``."""
    kind: EntryKind
    title: str
    username: str
    url: str
    category: str | None = None
    tags: list[str]
    favorite: bool
    password: SecretEdit
    notes: SecretEdit
    custom_fields: list[CustomFieldDraft]
    """Replaces the stored list; a missing field is removed."""


@dataclass(frozen=True, slots=True)
class GeneratorOptions:
    length: int = DEFAULT_GENERATED_LENGTH
    """8 to 128."""
    lowercase: bool = True
    uppercase: bool = True
    digits: bool = True
    symbols: bool = True


class Theme(enum.Enum):
    SYSTEM = "system"
    LIGHT = "light"
    DARK = "dark"


@dataclass(frozen=True, slots=True)
class Settings:
    """Preferences. They hold no secret and are stored as plain JSON."""

    theme: Theme = Theme.SYSTEM
    auto_lock_minutes: int = 5
    """Minutes without activity before locking: 1 to 120."""
    clipboard_seconds: int = 30
    """Seconds before the clipboard is cleared: 10 to 300."""
    lock_on_minimize: bool = False
    hide_from_capture: bool = True
    """Ask the system to leave the window out of screen captures."""
    generator: GeneratorOptions = field(default_factory=GeneratorOptions)


@dataclass(frozen=True, slots=True)
class PackageInfo:
    """The result of a verified backup, export, check, or restore."""

    file: VaultRef
    records: int
