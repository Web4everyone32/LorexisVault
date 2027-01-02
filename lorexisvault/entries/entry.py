"""Versioned credential entries stored as opaque record contents.

An :class:`Entry` is the plaintext that a client stores in one vault record.
The encoding is deterministic and strictly decoded. Encoding always writes
version 2; decoding accepts version 2 and the earlier version 1, which decodes
to an entry whose version 2 fields are empty.

All integers are big-endian. Text is UTF-8.

================  ========  ==================================================
Field             Prefix    Limit
================  ========  ==================================================
version                     ``2`` (or ``1``, see below)
title             u16       1 to 256 characters, none of them control
username          u16       1024 bytes
password          u16       4096 bytes
url               u16       4096 bytes
notes             u16       32768 bytes
favorite                    one byte, ``0`` or ``1``
created,                    u64 Unix seconds
modified
tags              u8 count  64 tags of 1 to 64 bytes, u8 prefix, strictly
                            ascending
category          u8        ``0`` for none, otherwise 1 to 64 bytes
trashed                     ``0``, or ``1`` and a u64 Unix time
password history  u8 count  20 items, oldest first: u64 replacement time and a
                            u16-prefixed password of 1 to 4096 bytes
custom fields     u8 count  32 fields, strictly ascending by name: u16-prefixed
                            name of 1 to 64 characters, kind byte (``0`` text,
                            ``1`` hidden), u16-prefixed value of up to 32768
                            bytes
padding           u16       that many zero bytes
================  ========  ==================================================

Version 1 is the same layout up to and including the tags, with nothing after
them.

The padding brings a version 2 encoding to exactly the smallest of
:data:`ENTRY_SIZE_BUCKETS` that holds the unpadded fields, so a record's
length reveals only its bucket. This is plain length padding inside the
already encrypted plaintext, not a cryptographic construction.

A whole encoding is at most :data:`MAX_ENTRY_BYTES`. Every mutator keeps that
true, so an entry always encodes. Mutators also reserve the 8 bytes of the
trashed time, and readers reject an entry that leaves no room for it. Every
accepted version 2 encoding re-encodes to the same bytes.

Passwords, former passwords, notes, and custom field values are Python
strings. They are redacted in ``repr`` output, but Python strings cannot be
overwritten, so keep entries only as long as they are needed. Timestamps come
from the caller; this module never reads a clock.
"""

import bisect
import enum
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Self

from lorexisvault.utilities.text import WHITESPACE, decode_utf8, encode_utf8, is_control

from .errors import EntryError, EntryErrorKind, EntryField, invalid

ENTRY_VERSION = 2
"""The version that :meth:`Entry.encode` writes."""
LEGACY_ENTRY_VERSION = 1
"""The earlier version, still accepted by :meth:`Entry.decode`."""
MAX_ENTRY_BYTES = 64 * 1024
MAX_TITLE_CHARS = 256
MAX_USERNAME_BYTES = 1024
MAX_PASSWORD_BYTES = 4096
MAX_URL_BYTES = 4096
MAX_NOTES_BYTES = 32 * 1024
MAX_TAGS = 64
MAX_TAG_BYTES = 64
MAX_CATEGORY_BYTES = 64
MAX_PASSWORD_HISTORY = 20
MAX_CUSTOM_FIELDS = 32
MAX_CUSTOM_FIELD_NAME_CHARS = 64
MAX_CUSTOM_FIELD_VALUE_BYTES = 32 * 1024

ENTRY_SIZE_BUCKETS = (256, 512, 1024, 2048, *range(4096, MAX_ENTRY_BYTES + 1, 4096))
"""The permitted lengths of a version 2 encoding."""

_TRASHED_RESERVE = 8
"""Bytes of the trashed time; always reserved so :meth:`Entry.trash` cannot fail."""

_FORBIDDEN_IN_LABELS = frozenset(
    map(
        chr,
        (
            0x00AD,
            0x061C,
            0x180E,
            *range(0x200B, 0x2010),
            *range(0x2028, 0x202F),
            *range(0x2060, 0x206A),
            0xFEFF,
            *range(0xFFF9, 0xFFFC),
        ),
    )
)
"""Format and separator characters that reorder or hide text."""


def padded_len(unpadded: int) -> int | None:
    """The smallest bucket of at least ``unpadded`` bytes, if there is one."""
    index = bisect.bisect_left(ENTRY_SIZE_BUCKETS, unpadded)
    return ENTRY_SIZE_BUCKETS[index] if index < len(ENTRY_SIZE_BUCKETS) else None


@dataclass(frozen=True, slots=True)
class PasswordHistoryItem:
    """A former password and the caller-supplied time it was replaced."""

    password: str = field(repr=False)
    replaced_at: int

    def encoded_len(self) -> int:
        return 8 + 2 + _size(self.password)


class CustomFieldKind(enum.Enum):
    """How a client presents a custom field value."""

    TEXT = 0
    """Shown by default."""
    HIDDEN = 1
    """Concealed until the user asks to reveal it."""


@dataclass(frozen=True, slots=True)
class CustomField:
    """A named value attached to an entry."""

    name: str
    kind: CustomFieldKind
    value: str = field(repr=False)

    def encoded_len(self) -> int:
        return 2 + _size(self.name) + 1 + 2 + _size(self.value)


class PasswordChange(enum.Enum):
    """What :meth:`Entry.change_password` did with the previous password."""

    RECORDED = "recorded"
    """It was appended to the history."""
    NOT_RECORDED = "not recorded"
    """Nothing was recorded: it was empty or unchanged."""
    HISTORY_DROPPED = "history dropped"
    """It did not fit, so the whole history, including it, was dropped."""


@dataclass(slots=True, init=False)
class Entry:
    """A credential entry whose every change is validated.

    A refused change raises :class:`EntryError` and leaves the entry as it was.
    """

    _title: str
    _username: str = field(repr=False)
    _password: str = field(repr=False)
    _url: str = field(repr=False)
    _notes: str = field(repr=False)
    favorite: bool
    _tags: tuple[str, ...]
    created: int
    modified: int
    _category: str | None
    _trashed_at: int | None
    _password_history: tuple[PasswordHistoryItem, ...]
    _custom_fields: tuple[CustomField, ...]

    def __init__(self, title: str, now: int) -> None:
        """Create an entry with a title and its creation time.

        The modification time starts equal and other fields start empty.
        """
        _check_title(title)
        self._title = title
        self._username = self._password = self._url = self._notes = ""
        self.favorite = False
        self._tags = ()
        self.created = self.modified = now
        self._category = None
        self._trashed_at = None
        self._password_history = ()
        self._custom_fields = ()

    def copy(self) -> Self:
        """An independent copy."""
        duplicate = object.__new__(type(self))
        for name in self.__slots__:
            setattr(duplicate, name, getattr(self, name))
        return duplicate

    @property
    def title(self) -> str:
        return self._title

    @title.setter
    def title(self, value: str) -> None:
        _check_title(value)
        self._check_budget(_size(self._title), _size(value))
        self._title = value

    @property
    def username(self) -> str:
        return self._username

    @username.setter
    def username(self, value: str) -> None:
        size = _check_len(value, MAX_USERNAME_BYTES, EntryField.USERNAME)
        self._check_budget(_size(self._username), size)
        self._username = value

    @property
    def password(self) -> str:
        return self._password

    @password.setter
    def password(self, value: str) -> None:
        """Replace the password without recording the previous one.

        Use :meth:`change_password` to keep it in the history.
        """
        size = _check_len(value, MAX_PASSWORD_BYTES, EntryField.PASSWORD)
        self._check_budget(_size(self._password), size)
        self._password = value

    @property
    def url(self) -> str:
        return self._url

    @url.setter
    def url(self, value: str) -> None:
        size = _check_len(value, MAX_URL_BYTES, EntryField.URL)
        self._check_budget(_size(self._url), size)
        self._url = value

    @property
    def notes(self) -> str:
        return self._notes

    @notes.setter
    def notes(self, value: str) -> None:
        size = _check_len(value, MAX_NOTES_BYTES, EntryField.NOTES)
        self._check_budget(_size(self._notes), size)
        self._notes = value

    @property
    def tags(self) -> tuple[str, ...]:
        """The tags in strictly ascending byte order."""
        return self._tags

    def set_tags(self, tags: Iterable[str]) -> None:
        """Replace the tags. Duplicates are removed and the tags are sorted."""
        unique = set()
        for tag in tags:
            _check_tag(tag)
            unique.add(tag)
        if len(unique) > MAX_TAGS:
            raise EntryError(EntryErrorKind.TOO_MANY_TAGS)
        # Code point order is also the byte order of UTF-8.
        ordered = tuple(sorted(unique))
        self._check_budget(_tags_len(self._tags), _tags_len(ordered))
        self._tags = ordered

    @property
    def category(self) -> str | None:
        return self._category

    @category.setter
    def category(self, value: str | None) -> None:
        if value is not None:
            _check_category(value)
        self._check_budget(_size(self._category or ""), _size(value or ""))
        self._category = value

    @property
    def trashed_at(self) -> int | None:
        """When the entry was moved to the recycle bin."""
        return self._trashed_at

    @property
    def is_trashed(self) -> bool:
        return self._trashed_at is not None

    def trash(self, now: int) -> None:
        """Move the entry to the recycle bin. One already there keeps its time."""
        if self._trashed_at is None:
            self._trashed_at = now

    def restore(self) -> None:
        """Take the entry out of the recycle bin."""
        self._trashed_at = None

    @property
    def password_history(self) -> tuple[PasswordHistoryItem, ...]:
        """Former passwords, oldest first."""
        return self._password_history

    def clear_password_history(self) -> None:
        self._password_history = ()

    def change_password(self, password: str, now: int) -> PasswordChange:
        """Replace the password and record the previous one.

        The previous password is appended to the history with the replacement
        time if it was not empty and changes. The oldest items are evicted
        first, to respect the count limit and to keep the entry within its
        size limit. If the previous password does not fit even then, the
        history is emptied and the result says so. The modification time is
        not changed.
        """
        size = _check_len(password, MAX_PASSWORD_BYTES, EntryField.PASSWORD)
        if self._password in ("", password):
            self.password = password
            return PasswordChange.NOT_RECORDED
        item = PasswordHistoryItem(self._password, now)
        fixed = (
            self._budget_len()
            - _size(self._password)
            + size
            - sum(old.encoded_len() for old in self._password_history)
        )
        kept = (*self._password_history, item)[-MAX_PASSWORD_HISTORY:]
        total = fixed + sum(old.encoded_len() for old in kept)
        while kept and total > MAX_ENTRY_BYTES:
            total -= kept[0].encoded_len()
            kept = kept[1:]
        if total > MAX_ENTRY_BYTES:
            raise EntryError(EntryErrorKind.TOO_LARGE)
        self._password_history = kept
        self._password = password
        return PasswordChange.RECORDED if kept else PasswordChange.HISTORY_DROPPED

    @property
    def custom_fields(self) -> tuple[CustomField, ...]:
        """Custom fields in strictly ascending name order."""
        return self._custom_fields

    def custom_field(self, name: str) -> CustomField | None:
        """The custom field with exactly this name."""
        return next((item for item in self._custom_fields if item.name == name), None)

    def set_custom_field(self, name: str, value: str, kind: CustomFieldKind) -> None:
        """Add a custom field or replace the one with the same name."""
        _check_custom_name(name)
        _check_len(value, MAX_CUSTOM_FIELD_VALUE_BYTES, EntryField.CUSTOM_FIELD_VALUE)
        new = CustomField(name, kind, value)
        old = self.custom_field(name)
        if old is None and len(self._custom_fields) >= MAX_CUSTOM_FIELDS:
            raise EntryError(EntryErrorKind.TOO_MANY_CUSTOM_FIELDS)
        self._check_budget(old.encoded_len() if old else 0, new.encoded_len())
        others = [item for item in self._custom_fields if item.name != name]
        self._custom_fields = tuple(sorted([*others, new], key=lambda item: item.name))

    def remove_custom_field(self, name: str) -> bool:
        """Remove a custom field and return whether there was one."""
        kept = tuple(item for item in self._custom_fields if item.name != name)
        removed = len(kept) != len(self._custom_fields)
        self._custom_fields = kept
        return removed

    def _unpadded_len(self) -> int:
        """The version 2 length up to and including the padding's prefix."""
        return (
            1
            + 2 * 5
            + sum(map(_size, (self._title, self._username, self._password, self._url, self._notes)))
            + 1
            + 16
            + _tags_len(self._tags)
            + 1
            + _size(self._category or "")
            + 1
            + (0 if self._trashed_at is None else _TRASHED_RESERVE)
            + 1
            + sum(item.encoded_len() for item in self._password_history)
            + 1
            + sum(item.encoded_len() for item in self._custom_fields)
            + 2
        )

    def _budget_len(self) -> int:
        """The unpadded length with the trashed time always counted."""
        return self._unpadded_len() + (_TRASHED_RESERVE if self._trashed_at is None else 0)

    def _check_budget(self, removed: int, added: int) -> None:
        if self._budget_len() - removed + added > MAX_ENTRY_BYTES:
            raise EntryError(EntryErrorKind.TOO_LARGE)

    def encode(self) -> bytearray:
        """Encode the entry as version 2.

        The output holds secrets; the caller wipes it after use.
        """
        unpadded = self._unpadded_len()
        total = padded_len(unpadded)
        if total is None:
            raise EntryError(EntryErrorKind.TOO_LARGE)
        writer = _Writer(total)
        writer.uint(ENTRY_VERSION, 1)
        for value in (self._title, self._username, self._password, self._url, self._notes):
            writer.text(value, 2)
        writer.uint(self.favorite, 1)
        writer.uint(self.created, 8)
        writer.uint(self.modified, 8)
        writer.uint(len(self._tags), 1)
        for tag in self._tags:
            writer.text(tag, 1)
        writer.text(self._category or "", 1)
        writer.uint(self._trashed_at is not None, 1)
        if self._trashed_at is not None:
            writer.uint(self._trashed_at, 8)
        writer.uint(len(self._password_history), 1)
        for item in self._password_history:
            writer.uint(item.replaced_at, 8)
            writer.text(item.password, 2)
        writer.uint(len(self._custom_fields), 1)
        for custom in self._custom_fields:
            writer.text(custom.name, 2)
            writer.uint(custom.kind.value, 1)
            writer.text(custom.value, 2)
        writer.uint(total - unpadded, 2)
        return writer.output

    @classmethod
    def decode(cls, data: bytes | bytearray | memoryview) -> Self:
        """Strictly decode a version 2 or version 1 entry."""
        if len(data) > MAX_ENTRY_BYTES:
            raise EntryError(EntryErrorKind.TOO_LARGE)
        reader = _Reader(memoryview(data))
        version = reader.uint(1)
        if version not in (ENTRY_VERSION, LEGACY_ENTRY_VERSION):
            raise EntryError(EntryErrorKind.UNSUPPORTED_VERSION)
        entry = cls(reader.text(2), 0)
        for name, limit, kind in (
            ("_username", MAX_USERNAME_BYTES, EntryField.USERNAME),
            ("_password", MAX_PASSWORD_BYTES, EntryField.PASSWORD),
            ("_url", MAX_URL_BYTES, EntryField.URL),
            ("_notes", MAX_NOTES_BYTES, EntryField.NOTES),
        ):
            value = reader.text(2)
            _check_len(value, limit, kind)
            setattr(entry, name, value)
        entry.favorite = reader.flag()
        entry.created = reader.uint(8)
        entry.modified = reader.uint(8)
        tags: list[str] = []
        for _ in range(reader.count(MAX_TAGS, EntryErrorKind.TOO_MANY_TAGS)):
            tag = reader.text(1)
            _check_tag(tag)
            if tags and tags[-1] >= tag:
                raise EntryError(EntryErrorKind.UNSORTED_TAGS)
            tags.append(tag)
        entry._tags = tuple(tags)
        if version == ENTRY_VERSION:
            entry._decode_v2_tail(reader)
        if reader.remaining():
            raise EntryError(EntryErrorKind.TRAILING_DATA)
        if version == ENTRY_VERSION:
            if padded_len(entry._unpadded_len()) != len(data):
                raise EntryError(EntryErrorKind.INVALID_PADDING)
            # Reject entries the mutators could not have produced.
            if entry._budget_len() > MAX_ENTRY_BYTES:
                raise EntryError(EntryErrorKind.TOO_LARGE)
        return entry

    def _decode_v2_tail(self, reader: "_Reader") -> None:
        category = reader.text(1)
        if category:
            _check_category(category)
            self._category = category
        if reader.flag():
            self._trashed_at = reader.uint(8)
        history = []
        for _ in range(reader.count(MAX_PASSWORD_HISTORY, EntryErrorKind.TOO_MANY_HISTORY_ITEMS)):
            replaced_at = reader.uint(8)
            password = reader.text(2)
            if not 0 < _size(password) <= MAX_PASSWORD_BYTES:
                raise invalid(EntryField.PASSWORD_HISTORY)
            history.append(PasswordHistoryItem(password, replaced_at))
        self._password_history = tuple(history)
        fields: list[CustomField] = []
        for _ in range(reader.count(MAX_CUSTOM_FIELDS, EntryErrorKind.TOO_MANY_CUSTOM_FIELDS)):
            name = reader.text(2)
            _check_custom_name(name)
            if fields and fields[-1].name >= name:
                raise EntryError(EntryErrorKind.UNSORTED_CUSTOM_FIELDS)
            kind = reader.uint(1)
            if kind > 1:
                raise EntryError(EntryErrorKind.INVALID_CUSTOM_FIELD_KIND)
            value = reader.text(2)
            _check_len(value, MAX_CUSTOM_FIELD_VALUE_BYTES, EntryField.CUSTOM_FIELD_VALUE)
            fields.append(CustomField(name, CustomFieldKind(kind), value))
        self._custom_fields = tuple(fields)
        if any(reader.take(reader.uint(2))):
            raise EntryError(EntryErrorKind.INVALID_PADDING)


class _Writer:
    """Fills a zeroed buffer of the final size, so padding needs no writes."""

    def __init__(self, size: int) -> None:
        self.output = bytearray(size)
        self._offset = 0

    def _put(self, data: bytes) -> None:
        end = self._offset + len(data)
        self.output[self._offset : end] = data
        self._offset = end

    def uint(self, value: int, width: int) -> None:
        self._put(value.to_bytes(width))

    def text(self, value: str, width: int) -> None:
        encoded = value.encode()
        self.uint(len(encoded), width)
        self._put(encoded)


class _Reader:
    def __init__(self, data: memoryview) -> None:
        self._data = data
        self._offset = 0

    def remaining(self) -> int:
        return len(self._data) - self._offset

    def take(self, length: int) -> memoryview:
        if self.remaining() < length:
            raise EntryError(EntryErrorKind.TRUNCATED)
        start = self._offset
        self._offset += length
        return self._data[start : self._offset]

    def uint(self, width: int) -> int:
        return int.from_bytes(self.take(width))

    def count(self, limit: int, too_many: EntryErrorKind) -> int:
        value = self.uint(1)
        if value > limit:
            raise EntryError(too_many)
        return value

    def flag(self) -> bool:
        value = self.uint(1)
        if value > 1:
            raise EntryError(EntryErrorKind.INVALID_FLAG)
        return value == 1

    def text(self, width: int) -> str:
        value = decode_utf8(self.take(self.uint(width)))
        if value is None:
            raise EntryError(EntryErrorKind.INVALID_UTF8)
        return value


def _size(value: str) -> int:
    return len(value) if value.isascii() else len(value.encode())


def _tags_len(tags: tuple[str, ...]) -> int:
    return 1 + sum(1 + _size(tag) for tag in tags)


def _check_len(value: str, limit: int, kind: EntryField) -> int:
    encoded = encode_utf8(value)
    if encoded is None:
        raise EntryError(EntryErrorKind.INVALID_UTF8)
    if len(encoded) > limit:
        raise invalid(kind)
    return len(encoded)


def _check_label(value: str, kind: EntryField) -> None:
    if encode_utf8(value) is None:
        raise EntryError(EntryErrorKind.INVALID_UTF8)
    if not value.strip(WHITESPACE) or any(
        is_control(char) or char in _FORBIDDEN_IN_LABELS for char in value
    ):
        raise invalid(kind)


def _check_title(value: str) -> None:
    _check_label(value, EntryField.TITLE)
    if len(value) > MAX_TITLE_CHARS:
        raise invalid(EntryField.TITLE)


def _check_custom_name(value: str) -> None:
    _check_label(value, EntryField.CUSTOM_FIELD_NAME)
    if len(value) > MAX_CUSTOM_FIELD_NAME_CHARS:
        raise invalid(EntryField.CUSTOM_FIELD_NAME)


def _check_tag(value: str) -> None:
    _check_label(value, EntryField.TAG)
    _check_len(value, MAX_TAG_BYTES, EntryField.TAG)


def _check_category(value: str) -> None:
    _check_label(value, EntryField.CATEGORY)
    _check_len(value, MAX_CATEGORY_BYTES, EntryField.CATEGORY)
