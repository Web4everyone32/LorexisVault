"""Validated text and identifiers used in authorization records.

Values that come from the vault show only their length in ``repr`` output, so
they cannot leak through a log line.
"""

import enum
import re
from dataclasses import dataclass
from typing import ClassVar, NewType, Self

from lorexisvault.utilities.errors import KindError
from lorexisvault.utilities.text import WHITESPACE, encode_utf8, is_control

AgentId = NewType("AgentId", bytes)
"""The random 16-byte identifier of an agent identity."""
InstanceId = NewType("InstanceId", bytes)
"""A random 16-byte value that distinguishes one server process run from every
other. It is part of every approval identifier and call token the process
issues, so those of another process or an earlier run never match."""
GrantId = NewType("GrantId", int)
"""Assigned in increasing order from 1. It is not a secret and grants nothing."""
OperationDigest = NewType("OperationDigest", bytes)
"""A caller-computed 32-byte digest of the canonical description of one
operation. The engine only binds an approval to it. The server must compute it
from the validated operation and never accept it from a client."""


class TextErrorKind(enum.Enum):
    EMPTY = "value is empty"
    TOO_LONG = "value is too long"
    INVALID_CHARACTER = "value contains a character that is not allowed"
    SURROUNDING_WHITESPACE = "value starts or ends with whitespace"
    INVALID_IDENTIFIER = "invalid identifier"


class TextError(KindError[TextErrorKind]):
    """A value was rejected. Carries no part of it."""


_FORBIDDEN = re.compile(
    "[\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ufff9-\ufffb"
    "\u034f\u115f\u1160\u3164\uffa0\U000e0000-\U000e007f]"
)
"""Invisible formatting characters that entry labels forbid, and characters
that render as nothing and so let two different labels look identical: the
combining grapheme joiner, the Hangul fillers, and the tag characters. An
entry label with one of the latter cannot be represented here. The server must
treat it as absent, which is safe because selectors only ever allow."""


@dataclass(frozen=True, slots=True, order=True, repr=False)
class _Text:
    value: str

    MAX_BYTES: ClassVar[int] = 64
    _PATTERN: ClassVar[re.Pattern[str] | None] = None
    """The exact form of a token, or ``None`` for a label."""
    _PADDING: ClassVar[bool] = False
    """Whether a label may start or end with whitespace."""
    _REDACTED: ClassVar[bool] = True

    def __post_init__(self) -> None:
        value = self.value
        blank = not value if self._PATTERN else not value.strip(WHITESPACE)
        if blank:
            raise TextError(TextErrorKind.EMPTY)
        encoded = encode_utf8(value)
        if encoded is None:
            raise TextError(TextErrorKind.INVALID_CHARACTER)
        if len(encoded) > self.MAX_BYTES:
            raise TextError(TextErrorKind.TOO_LONG)
        if self._PATTERN:
            if not self._PATTERN.fullmatch(value):
                raise TextError(TextErrorKind.INVALID_CHARACTER)
            return
        if any(map(is_control, value)) or _FORBIDDEN.search(value):
            raise TextError(TextErrorKind.INVALID_CHARACTER)
        if not self._PADDING and value.strip(WHITESPACE) != value:
            raise TextError(TextErrorKind.SURROUNDING_WHITESPACE)

    def __repr__(self) -> str:
        shown = f"<{len(self.value.encode())} bytes>" if self._REDACTED else repr(self.value)
        return f"{type(self).__name__}({shown})"


class DisplayName(_Text):
    """The name of an agent identity, for people only: 1 to 64 bytes."""

    __slots__ = ()
    _REDACTED = False


class Tag(_Text):
    """An entry tag of 1 to 64 bytes, compared exactly, with its whitespace."""

    __slots__ = ()
    _PADDING = True


class Category(_Text):
    """An entry category of 1 to 64 bytes, compared exactly."""

    __slots__ = ()
    _PADDING = True


class EntryRef(_Text):
    """A stable reference to one entry: 1 to 128 ASCII letters, digits, ``-``
    or ``_``.

    This is deliberately not the handle an agent sees. Handles are random per
    server process, so a stored grant could not name one.
    """

    __slots__ = ()
    MAX_BYTES = 128
    _PATTERN = re.compile(r"[A-Za-z0-9_-]+")


class ParameterName(_Text):
    """A parameter in a tool's schema: 1 to 64 lowercase ASCII letters, digits,
    and ``_``, starting with a letter."""

    __slots__ = ()
    _PATTERN = re.compile(r"[a-z][a-z0-9_]*")
    _REDACTED = False


class OperationDescription(_Text):
    """What the approval surface shows the user: 1 to 1024 bytes.

    The server builds it. It must not contain passwords, notes, field values,
    tokens, or full URLs with query strings.
    """

    __slots__ = ()
    MAX_BYTES = 1024


def agent_id(value: bytes) -> AgentId:
    return AgentId(_random_id(value))


def instance_id(value: bytes) -> InstanceId:
    return InstanceId(_random_id(value))


def operation_digest(value: bytes) -> OperationDigest:
    if len(value) != 32:
        raise TextError(TextErrorKind.INVALID_IDENTIFIER)
    return OperationDigest(value)


def _random_id(value: bytes) -> bytes:
    """All zero is what an uninitialized buffer holds, so it is rejected."""
    if len(value) != 16 or not any(value):
        raise TextError(TextErrorKind.INVALID_IDENTIFIER)
    return value


@dataclass(frozen=True, slots=True, order=True)
class ApprovalId:
    """The issuing instance and a sequence number unique in the shared state.

    Its text form is ``<32 hex digits>-<sequence>``. It is not a secret: only
    the administrator surface can approve, and it must also present the digest.
    """

    instance: InstanceId
    seq: int

    def __str__(self) -> str:
        return f"{self.instance.hex()}-{self.seq}"

    @classmethod
    def parse(cls, value: str) -> Self:
        match = re.fullmatch(r"([0-9a-f]{32})-([1-9][0-9]{0,19})", value)
        if not match or int(match[2]) >= 1 << 64:
            raise TextError(TextErrorKind.INVALID_IDENTIFIER)
        return cls(instance_id(bytes.fromhex(match[1])), int(match[2]))
