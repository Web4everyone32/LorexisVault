"""Reading and editing entries of an open vault.

Lists, details, and the rules for a saved draft. Decoded entries live only
inside these calls.
"""

from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from lorexisvault.core import RecordContents, Staged, UnlockedVault
from lorexisvault.crypto import SecretKey, hmac_sha256, wipe
from lorexisvault.entries import (
    CustomFieldKind,
    Entry,
    EntryError,
    PasswordChange,
    duplicate_groups,
    normalized_host,
)
from lorexisvault.utilities.text import WHITESPACE
from lorexisvault.vault_format import FormatError, v1
from lorexisvault.vault_format.v1 import RecordId, VaultSnapshot

from .errors import AppError, ErrorCode, invalid
from .model import (
    CustomFieldView,
    CustomRef,
    EntryDetail,
    EntryDraft,
    EntryKind,
    EntryList,
    EntrySummary,
    FieldRef,
    HistoryRef,
    HistoryView,
    ListQuery,
    NamedCount,
    Overview,
    PlainField,
    ReusedGroup,
    SecretText,
    View,
)

_SHORT_PASSWORD_CHARS = 12
"""Passwords with fewer characters are reported as short."""
_RECENT_ENTRIES = 6
_HEX = frozenset("0123456789abcdef")


def parse_id(text: str) -> RecordId:
    """Parse an identifier as the interface received it.

    Anything else names no entry.
    """
    if len(text) == 32 and _HEX.issuperset(text):
        try:
            return v1.record_id(bytes.fromhex(text))
        except FormatError:
            pass
    raise AppError(ErrorCode.NOT_FOUND)


@dataclass(frozen=True)
class Open:
    """An unlocked vault and the exact rows it authenticated.

    The operations that use it share it. Its key is overwritten when the last
    of them ends, because nothing refers to it any more.
    """

    path: Path
    vault: UnlockedVault
    snapshot: VaultSnapshot

    def entries(self) -> list[tuple[RecordId, Entry]]:
        """Decrypt every entry, sorted by title without case, then identifier."""
        decoded = [(key, _decode(data)) for key, data in self.vault.read_all(self.snapshot)]
        return sorted(decoded, key=lambda item: (item[1].title.lower(), item[0]))

    def read(self, record_id: RecordId) -> Entry:
        return _decode(self.vault.read_record(self.snapshot, record_id))

    def stage(self, record_id: RecordId | None, entry: Entry) -> tuple[RecordId, Staged]:
        """Stage ``entry`` as a new record, or over an existing one."""
        encoded = entry.encode()
        try:
            if record_id is None:
                return self.vault.insert_record(self.snapshot, encoded)
            return record_id, self.vault.put_record(self.snapshot, record_id, encoded)
        finally:
            wipe(encoded)


def _decode(contents: RecordContents) -> Entry:
    with contents:
        try:
            return Entry.decode(contents.expose_secret())
        except EntryError:
            raise AppError(ErrorCode.DAMAGED) from None


def _kind(entry: Entry) -> EntryKind:
    login = entry.username or entry.password or entry.url
    return EntryKind.LOGIN if login else EntryKind.NOTE


def _summary(record_id: RecordId, entry: Entry) -> EntrySummary:
    return EntrySummary(
        id=record_id.hex(),
        kind=_kind(entry),
        title=entry.title,
        username=entry.username,
        host=normalized_host(entry.url),
        category=entry.category,
        favorite=entry.favorite,
        modified=entry.modified,
    )


@cache
def _revision_key() -> SecretKey:
    return SecretKey.generate()


def revision(record_id: RecordId, entry: Entry) -> str:
    """Identifies an entry's contents.

    It does not depend on the vault key, so a rotation, which rewrites every
    record, leaves it alone. It is keyed with a random value of this process,
    because a plain digest would let whoever sees it test guesses of the
    contents.
    """
    encoded = entry.encode()
    try:
        return hmac_sha256(_revision_key(), record_id + encoded).hex()
    finally:
        wipe(encoded)


def detail(record_id: RecordId, entry: Entry, *, history_dropped: bool = False) -> EntryDetail:
    return EntryDetail(
        id=record_id.hex(),
        kind=_kind(entry),
        revision=revision(record_id, entry),
        title=entry.title,
        username=entry.username,
        url=entry.url,
        category=entry.category,
        tags=list(entry.tags),
        favorite=entry.favorite,
        has_password=bool(entry.password),
        has_notes=bool(entry.notes),
        custom_fields=[
            CustomFieldView(
                item.name,
                item.kind is CustomFieldKind.HIDDEN,
                None if item.kind is CustomFieldKind.HIDDEN else item.value,
            )
            for item in entry.custom_fields
        ],
        history=[
            HistoryView(index, item.replaced_at)
            for index, item in enumerate(reversed(entry.password_history))
        ],
        created=entry.created,
        modified=entry.modified,
        trashed_at=entry.trashed_at,
        history_dropped=history_dropped,
    )


def list_entries(opened: Open, query: ListQuery) -> EntryList:
    entries = opened.entries()
    live = [entry for _, entry in entries if not entry.is_trashed]
    text = query.text.strip(WHITESPACE).lower()
    return EntryList(
        entries=[_summary(key, entry) for key, entry in entries if _matches(entry, query, text)],
        categories=_counts(Counter(entry.category for entry in live if entry.category)),
        tags=_counts(Counter(tag for entry in live for tag in entry.tags)),
    )


def _counts(names: Counter[str]) -> list[NamedCount]:
    return [NamedCount(name, count) for name, count in sorted(names.items())]


def _in_view(entry: Entry, view: View) -> bool:
    match view:
        case View.LOGINS:
            return _kind(entry) is EntryKind.LOGIN
        case View.NOTES:
            return _kind(entry) is EntryKind.NOTE
        case View.FAVORITES:
            return entry.favorite
        case View.ALL | View.TRASH:
            return True


def _matches(entry: Entry, query: ListQuery, text: str) -> bool:
    """``text`` is lowercase and trimmed. An empty filter admits everything."""
    if entry.is_trashed is not (query.view is View.TRASH):
        return False
    visible = (entry.title, entry.username, entry.url, entry.category or "", *entry.tags)
    return (
        _in_view(entry, query.view)
        and (not query.category or entry.category == query.category)
        and (not query.tag or query.tag in entry.tags)
        and (not text or any(text in value.lower() for value in visible))
    )


def overview(opened: Open) -> Overview:
    entries = opened.entries()
    live = [(key, entry) for key, entry in entries if not entry.is_trashed]
    logins = [(key, entry) for key, entry in live if _kind(entry) is EntryKind.LOGIN]
    # The groups hold only positions, never a password.
    groups = duplicate_groups([(index, entry) for index, (_, entry) in enumerate(live)])
    # Stable, so equal times stay in title order.
    recent = sorted(live, key=lambda item: -item[1].modified)[:_RECENT_ENTRIES]
    return Overview(
        logins=len(logins),
        notes=len(live) - len(logins),
        favorites=sum(entry.favorite for _, entry in live),
        trashed=len(entries) - len(live),
        without_password=[_summary(key, entry) for key, entry in logins if not entry.password],
        short_passwords=[
            _summary(key, entry)
            for key, entry in live
            if 0 < len(entry.password) < _SHORT_PASSWORD_CHARS
        ],
        reused_passwords=[
            ReusedGroup([_summary(*live[index]) for index in members])
            for members in groups.same_password
        ],
        recent=[_summary(key, entry) for key, entry in recent],
    )


def reveal(record_id: RecordId, entry: Entry, field: FieldRef) -> SecretText:
    match field:
        case PlainField.USERNAME:
            return SecretText(entry.username)
        case PlainField.URL:
            return SecretText(entry.url)
        case PlainField.PASSWORD:
            return SecretText(entry.password)
        case PlainField.NOTES:
            return SecretText(entry.notes)
        case CustomRef(name):
            if custom := entry.custom_field(name):
                return SecretText(custom.value)
        case HistoryRef(index, claimed):
            if revision(record_id, entry) != claimed:
                raise AppError(ErrorCode.CONFLICT)
            if index < len(entry.password_history):
                return SecretText(entry.password_history[-1 - index].password)
    raise AppError(ErrorCode.NOT_FOUND)


def stamp(entry: Entry, now: int) -> None:
    """Set the modification time as every edit does."""
    entry.modified = max(now, entry.created)


@contextmanager
def _naming(field: str) -> Iterator[None]:
    """Report a refused value with the field it was for."""
    try:
        yield
    except EntryError:
        raise invalid(field) from None


def apply(draft: EntryDraft, stored: Entry | None, now: int) -> tuple[Entry, bool]:
    """Turn a draft into the entry to store.

    ``stored`` is the entry being edited, which this changes. Also returns
    whether the replaced password did not fit into the history, which is then
    gone.
    """
    _check_kind(draft, stored)
    _check_custom_fields(draft, stored)
    if stored is None:
        with _naming("title"):
            stored = Entry(draft.title, now)
    entry = stored
    # Release what the draft replaces first, so the size limit applies to the
    # result and not to old and new values together.
    kept = {item.name for item in draft.custom_fields if item.value is None}
    for item in entry.custom_fields:
        if item.name not in kept:
            entry.remove_custom_field(item.name)
    entry.username = entry.url = ""
    entry.category = None
    entry.set_tags(())
    if draft.notes is not None:
        entry.notes = ""

    with _naming("title"):
        entry.title = draft.title
    with _naming("username"):
        entry.username = draft.username
    with _naming("url"):
        entry.url = draft.url
    with _naming("category"):
        entry.category = draft.category or None
    with _naming("tags"):
        entry.set_tags(draft.tags)
    entry.favorite = draft.favorite
    if draft.notes is not None:
        with _naming("notes"):
            entry.notes = draft.notes.expose()
    with _naming("customFields"):
        for custom in draft.custom_fields:
            if custom.value is not None:
                entry.set_custom_field(
                    custom.name, custom.value.expose(), _custom_kind(custom.hidden)
                )
    # Last, because it drops old history to fit the final size.
    dropped = False
    if draft.password is not None:
        with _naming("password"):
            change = entry.change_password(draft.password.expose(), now)
        dropped = change is PasswordChange.HISTORY_DROPPED
    stamp(entry, now)
    return entry, dropped


def _custom_kind(hidden: bool) -> CustomFieldKind:
    return CustomFieldKind.HIDDEN if hidden else CustomFieldKind.TEXT


def _check_kind(draft: EntryDraft, stored: Entry | None) -> None:
    """A login has a username, password, or URL; a note has none of them."""
    if draft.password is not None:
        password = draft.password.expose()
    else:
        password = stored.password if stored else ""
    values = {"username": draft.username, "password": password, "url": draft.url}
    present = next((name for name, value in values.items() if value), None)
    if draft.kind is EntryKind.LOGIN and present is None:
        raise invalid("username")
    if draft.kind is EntryKind.NOTE and present is not None:
        raise invalid(present)


def _check_custom_fields(draft: EntryDraft, stored: Entry | None) -> None:
    """Names are unique, and a kept field exists with the same visibility."""
    names = [item.name for item in draft.custom_fields]
    if len(set(names)) != len(names):
        raise invalid("customFields")
    for item in draft.custom_fields:
        if item.value is None:
            known = stored.custom_field(item.name) if stored else None
            if known is None or known.kind is not _custom_kind(item.hidden):
                raise invalid("customFields")
