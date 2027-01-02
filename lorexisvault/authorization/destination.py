"""Exact network origins that a credential may be used for."""

import enum
import re
from dataclasses import dataclass
from typing import Self

from lorexisvault.utilities.errors import KindError
from lorexisvault.utilities.text import is_control


class Scheme(enum.StrEnum):
    HTTPS = "https"
    HTTP = "http"
    """Accepted so that an administrator can name a plain-HTTP destination
    deliberately. It is never implied by ``https``."""

    @property
    def default_port(self) -> int:
        return 443 if self is Scheme.HTTPS else 80


class DestinationErrorKind(enum.Enum):
    UNSUPPORTED_SCHEME = "destination scheme must be https or http"
    NON_ASCII = "destination must be ASCII; use the punycode form"
    WHITESPACE = "destination contains whitespace or a control character"
    USERINFO = "destination must not contain userinfo"
    PERCENT_ENCODED = "destination must not be percent-encoded"
    WILDCARD = "destination must not contain a wildcard"
    NOT_AN_ORIGIN = "destination must be an origin with no path, query, or fragment"
    NON_CANONICAL = "destination host must be lowercase with no trailing dot"
    IP_LITERAL = "destination host must not be an IP address"
    INVALID_HOST = "destination host is not a valid DNS name"
    INVALID_PORT = "destination port is invalid"


class DestinationError(KindError[DestinationErrorKind]):
    """A destination was rejected. Carries no part of it."""


_AMBIGUOUS = (
    ("@", DestinationErrorKind.USERINFO),
    ("%", DestinationErrorKind.PERCENT_ENCODED),
    ("*", DestinationErrorKind.WILDCARD),
    ("/?#\\", DestinationErrorKind.NOT_AN_ORIGIN),
    ("[]", DestinationErrorKind.IP_LITERAL),
)
_NUMERIC_LABEL = re.compile(r"[0-9]+|0x[0-9a-f]*")
"""A final label that a URL parser would read as part of an IPv4 address."""
_LABEL = re.compile(r"(?!..--)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?|xn--[a-z0-9-]{0,58}[a-z0-9]")
"""Only punycode labels may have hyphens in positions three and four."""


@dataclass(frozen=True, slots=True, order=True, repr=False)
class Destination:
    """An exact origin: scheme, DNS host, and port.

    Two destinations match only if all three are equal. There are no wildcards
    and no normalization: anything not already canonical is an error, so a
    near miss is never silently equal or silently different.

    The host is a lowercase ASCII DNS name of at least two labels whose last
    one starts with a letter. IP addresses are rejected entirely, with every
    host whose last label is numeric: URL parsers read hosts such as ``127.1``
    and ``0x7f.1`` as addresses, so one string could name different machines
    in different components.

    ``repr`` does not show the origin. Use :attr:`origin` where it must be
    shown.
    """

    scheme: Scheme
    host: str
    port: int

    def __post_init__(self) -> None:
        _check_characters(self.host)
        if ":" in self.host:
            raise DestinationError(DestinationErrorKind.INVALID_HOST)
        _check_host(self.host)
        if not 1 <= self.port <= 0xFFFF:
            raise DestinationError(DestinationErrorKind.INVALID_PORT)

    @classmethod
    def parse(cls, value: str) -> Self:
        """Parse ``scheme://host[:port]``.

        An omitted port means the scheme's default, so ``https://a.example``
        and ``https://a.example:443`` are the same destination.
        """
        _check_text(value)
        name, separator, rest = value.partition("://")
        if not separator or name not in tuple(Scheme):
            raise DestinationError(DestinationErrorKind.UNSUPPORTED_SCHEME)
        scheme = Scheme(name)
        _check_characters(rest)
        host, separator, port = rest.partition(":")
        if not separator:
            return cls(scheme, host, scheme.default_port)
        if not re.fullmatch(r"[1-9][0-9]{0,4}", port):
            raise DestinationError(DestinationErrorKind.INVALID_PORT)
        return cls(scheme, host, int(port))

    @property
    def origin(self) -> str:
        """The origin with an explicit port."""
        return f"{self.scheme}://{self.host}:{self.port}"

    def __repr__(self) -> str:
        return "Destination(..)"


def _check_text(value: str) -> None:
    if not value.isascii():
        raise DestinationError(DestinationErrorKind.NON_ASCII)
    if " " in value or any(map(is_control, value)):
        raise DestinationError(DestinationErrorKind.WHITESPACE)


def _check_characters(authority: str) -> None:
    _check_text(authority)
    for characters, kind in _AMBIGUOUS:
        if any(char in authority for char in characters):
            raise DestinationError(kind)


def _check_host(host: str) -> None:
    if not 1 <= len(host) <= 253:
        raise DestinationError(DestinationErrorKind.INVALID_HOST)
    if host != host.lower() or host.endswith("."):
        raise DestinationError(DestinationErrorKind.NON_CANONICAL)
    labels = host.split(".")
    if _NUMERIC_LABEL.fullmatch(labels[-1]):
        raise DestinationError(DestinationErrorKind.IP_LITERAL)
    if len(labels) < 2 or not all(map(_LABEL.fullmatch, labels)) or not labels[-1][0].isalpha():
        raise DestinationError(DestinationErrorKind.INVALID_HOST)
