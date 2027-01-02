"""The interactive vault service behind the desktop application.

:class:`Service` owns the unlocked session, the idle timer, and the settings.
It has no user interface types and returns no secret except from
:meth:`Service.reveal` and :meth:`Service.generate`, each for one explicit
request. ADR 0011 holds the rules this package implements.
"""

from .errors import AppError, ErrorCode
from .model import (
    CustomFieldDraft,
    CustomFieldView,
    CustomRef,
    EntryDetail,
    EntryDraft,
    EntryKind,
    EntryList,
    EntrySummary,
    FieldRef,
    GeneratorOptions,
    HistoryRef,
    HistoryView,
    ListQuery,
    LockReason,
    NamedCount,
    Overview,
    PackageInfo,
    PlainField,
    ReusedGroup,
    SecretEdit,
    SecretText,
    SessionPhase,
    SessionView,
    Settings,
    Theme,
    VaultRef,
    View,
)
from .service import Clock, Service, SystemClock

__all__ = [
    "AppError",
    "Clock",
    "CustomFieldDraft",
    "CustomFieldView",
    "CustomRef",
    "EntryDetail",
    "EntryDraft",
    "EntryKind",
    "EntryList",
    "EntrySummary",
    "ErrorCode",
    "FieldRef",
    "GeneratorOptions",
    "HistoryRef",
    "HistoryView",
    "ListQuery",
    "LockReason",
    "NamedCount",
    "Overview",
    "PackageInfo",
    "PlainField",
    "ReusedGroup",
    "SecretEdit",
    "SecretText",
    "Service",
    "SessionPhase",
    "SessionView",
    "Settings",
    "SystemClock",
    "Theme",
    "VaultRef",
    "View",
]
