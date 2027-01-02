"""Credential entries: validation, encoding, and duplicate detection."""

from .duplicates import DuplicateGroups, duplicate_groups, normalized_host
from .entry import (
    CustomField,
    CustomFieldKind,
    Entry,
    PasswordChange,
    PasswordHistoryItem,
)
from .errors import EntryError, EntryErrorKind, EntryField

__all__ = [
    "CustomField",
    "CustomFieldKind",
    "DuplicateGroups",
    "Entry",
    "EntryError",
    "EntryErrorKind",
    "EntryField",
    "PasswordChange",
    "PasswordHistoryItem",
    "duplicate_groups",
    "normalized_host",
]
