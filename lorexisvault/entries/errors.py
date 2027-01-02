"""Failures of entry validation and encoding."""

import enum

from lorexisvault.utilities.errors import KindError


class EntryField(enum.Enum):
    """A field of an entry, named in errors without its value."""

    TITLE = "title"
    USERNAME = "username"
    PASSWORD = "password"
    URL = "url"
    NOTES = "notes"
    TAG = "tag"
    CATEGORY = "category"
    PASSWORD_HISTORY = "password history"
    CUSTOM_FIELD_NAME = "custom field name"
    CUSTOM_FIELD_VALUE = "custom field value"


class EntryErrorKind(enum.Enum):
    UNSUPPORTED_VERSION = "unsupported entry version"
    TRUNCATED = "entry encoding is truncated"
    TRAILING_DATA = "entry encoding has trailing data"
    TOO_LARGE = "entry exceeds the size limit"
    INVALID_UTF8 = "entry text is not valid UTF-8"
    INVALID_FIELD = "invalid entry field"
    """A field is empty where a value is required, too long, or holds a
    character that is not allowed. The detail is the :class:`EntryField`."""
    TOO_MANY_TAGS = "entry has too many tags"
    UNSORTED_TAGS = "entry tags are duplicated or unsorted"
    INVALID_FLAG = "invalid entry flag"
    TOO_MANY_HISTORY_ITEMS = "entry has too many former passwords"
    TOO_MANY_CUSTOM_FIELDS = "entry has too many custom fields"
    UNSORTED_CUSTOM_FIELDS = "entry custom fields are duplicated or unsorted"
    INVALID_CUSTOM_FIELD_KIND = "invalid entry custom field kind"
    INVALID_PADDING = "invalid entry padding"


class EntryError(KindError[EntryErrorKind]):
    """An entry could not be built, encoded, or decoded."""

    def __str__(self) -> str:
        if isinstance(self.detail, EntryField):
            return f"invalid entry {self.detail.value}"
        return super().__str__()


def invalid(field: EntryField) -> EntryError:
    return EntryError(EntryErrorKind.INVALID_FIELD, field)
