"""What every vault command shares: locating, unlocking, and selecting."""

import enum
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Self

from lorexisvault.core import KdfProfile, UnlockedVault
from lorexisvault.crypto import SecretBuffer, wipe
from lorexisvault.entries import Entry, EntryError
from lorexisvault.storage import StorageError, StorageErrorKind, VaultStore, has_reserved_suffix
from lorexisvault.vault_format.v1 import RecordId, VaultSnapshot

from . import config
from .errors import CliError, conflict, not_found, rejected, runtime, usage
from .locations import Source, vault_path
from .parser import Parsed
from .prompt import Prompter

type Entries = list[tuple[RecordId, Entry]]

_MAX_PASSPHRASE_BYTES = 1024
_HEX = frozenset("0123456789abcdef")


@dataclass
class Unlocked:
    """An authenticated vault for the duration of one command."""

    store: VaultStore
    snapshot: VaultSnapshot
    session: UnlockedVault
    passphrase: SecretBuffer

    def entries(self) -> Entries:
        return decode_entries(self.session, self.snapshot)

    def add(self, entry: Entry) -> RecordId:
        encoded = entry.encode()
        try:
            record_id, staged = self.session.insert_record(self.snapshot, encoded)
        finally:
            wipe(encoded)
        self.commit(staged.snapshot)
        return record_id

    def put(self, record_id: RecordId, entry: Entry) -> None:
        encoded = entry.encode()
        try:
            staged = self.session.put_record(self.snapshot, record_id, encoded)
        finally:
            wipe(encoded)
        self.commit(staged.snapshot)

    def commit(self, following: VaultSnapshot) -> None:
        """Commit against the snapshot that this command loaded."""
        self.store.commit(self.snapshot, following)


def decode_entries(session: UnlockedVault, snapshot: VaultSnapshot) -> Entries:
    """Decrypt every entry, sorted by title and then identifier."""
    entries = []
    for record_id, contents in session.read_all(snapshot):
        with contents:
            try:
                entry = Entry.decode(contents.expose_secret())
            except EntryError:
                # Damaged data, not a usage mistake.
                raise runtime(f"stored entry {record_id.hex()} could not be decoded") from None
        entries.append((record_id, entry))
    return sorted(entries, key=lambda item: (item[1].title.lower(), item[1].title, item[0]))


class Context:
    def __init__(self, parsed: Parsed, vault: str | None, stdin_mode: bool) -> None:
        given = parsed.raw("--vault")
        self._vault = vault if given is None else given
        self.prompter = Prompter(stdin_mode or parsed.has("--passphrase-stdin"))
        self._unlocked: Unlocked | None = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        """Close the vault, if the command opened it, and wipe its keys."""
        if self._unlocked:
            self._unlocked.store.close()
            self._unlocked.session.lock()
            wipe(self._unlocked.passphrase)

    def vault_path(self) -> tuple[Path, Source]:
        return vault_path(self._vault, lambda: config.load().vault)

    def existing_vault(self) -> Path:
        path, _ = self.vault_path()
        if not os.path.exists(path):  # noqa: PTH110 - never raises
            raise not_found("no vault at the configured path; run lvault init to create one")
        return path

    def passphrase(self) -> SecretBuffer:
        return SecretBuffer(self.prompter.secret("Vault passphrase: ", "vault passphrase").encode())

    def unlock(self) -> Unlocked:
        """Open the vault, ask for the passphrase, and authenticate."""
        self.prompter.ensure_available()
        store = VaultStore.open(self.existing_vault())
        try:
            snapshot = store.load()
            passphrase = self.passphrase()
            session = UnlockedVault.unlock(snapshot, passphrase)
        except BaseException:
            store.close()
            raise
        self._unlocked = Unlocked(store, snapshot, session, passphrase)
        return self._unlocked

    def require_yes(self, parsed: Parsed, command: str) -> bool:
        """Whether ``--yes`` was given.

        Without it, a command whose secrets come from standard input is
        refused before it unlocks anything.
        """
        confirmed = parsed.has("--yes")
        if not confirmed and self.prompter.stdin_mode:
            raise usage(f"{command} with --passphrase-stdin needs --yes")
        return confirmed

    def new_passphrase(self, name: str) -> SecretBuffer:
        """Ask twice for a new passphrase and check its length."""
        text = self.prompter.new_secret(f"New {name}: ", f"Confirm new {name}: ", f"new {name}")
        passphrase = SecretBuffer(text.encode())
        if not 0 < len(passphrase) <= _MAX_PASSPHRASE_BYTES:
            raise rejected("the new passphrase must be 1 to 1024 bytes; nothing was changed")
        return passphrase


def now() -> int:
    return max(int(time.time()), 0)


def short_id(record_id: RecordId) -> str:
    return record_id.hex()[:8]


def kdf_profile(parsed: Parsed) -> KdfProfile:
    match parsed.value("--kdf-profile"):
        case None | "default":
            return KdfProfile.V1_DEFAULT
        case "minimum":
            print(
                "warning: --kdf-profile minimum is for automated tests only "
                "and weakens passphrase protection",
                file=sys.stderr,
            )
            return KdfProfile.V1_MINIMUM
    raise usage("--kdf-profile must be default or minimum")


def refuse_existing(path: Path) -> None:
    if has_reserved_suffix(path):
        raise StorageError(StorageErrorKind.RESERVED_NAME)
    if any(os.path.exists(f"{path}{suffix}") for suffix in ("", "-journal")):  # noqa: PTH110
        raise conflict("a file already exists at the destination")


class Scope(enum.Enum):
    """Which entries a selector may match."""

    LIVE = enum.auto()
    """Entries outside the trash."""
    TRASHED = enum.auto()
    ALL = enum.auto()
    """Titles are unique across the trash, so this is unambiguous."""

    def admits(self, entry: Entry) -> bool:
        return self is Scope.ALL or entry.is_trashed is (self is Scope.TRASHED)


def select(entries: Entries, selector: str, scope: Scope) -> tuple[RecordId, Entry]:
    """Find one entry by identifier or title.

    Accepts a full or unique-prefix identifier of at least eight hexadecimal
    digits, an exact title, or a unique title without regard to case.
    """
    candidates = [item for item in entries if scope.admits(item[1])]
    lower = selector.lower()
    exact = [item for item in candidates if item[1].title == selector]
    if 8 <= len(lower) <= 32 and _HEX.issuperset(lower):
        found = [item for item in candidates if item[0].hex().startswith(lower)]
        # An identifier wins only when no other entry has that exact title.
        if len(found) > 1 or (found and any(item is not found[0] for item in exact)):
            raise _ambiguous()
        if found:
            return found[0]
    folded = [item for item in candidates if item[1].title.lower() == lower]
    matches = exact or folded
    if len(matches) > 1:
        raise _ambiguous()
    if not matches:
        trash = " in the trash" if scope is Scope.TRASHED else ""
        raise not_found(f"entry not found{trash}")
    return matches[0]


def _ambiguous() -> CliError:
    return usage("the selector matches more than one entry; use the entry id")


def selector(parsed: Parsed, command: str) -> str:
    text = parsed.positional(0, "entry selector")
    if text is None:
        raise usage(f"{command} needs an entry id or title")
    return text
