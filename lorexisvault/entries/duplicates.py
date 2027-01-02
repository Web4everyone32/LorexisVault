"""Duplicate detection across a user's own entries.

Passwords are compared with ordinary equality, because the comparison is
between the user's own values. No password is logged or returned.
"""

import string
from collections.abc import Hashable, Iterable, Sequence
from dataclasses import dataclass

from lorexisvault.utilities.text import WHITESPACE, is_control

from .entry import Entry

_SCHEME = frozenset(string.ascii_letters + string.digits + "+-.")
_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


@dataclass(frozen=True, slots=True)
class DuplicateGroups[Id]:
    """Groups of entries that share a credential, each with two members or more.

    Groups appear in the order of their first member, and members keep the
    input order.
    """

    same_password: list[list[Id]]
    """Entries with identical, non-empty passwords."""
    same_login: list[list[Id]]
    """Entries with the same :func:`normalized_host` and the same, non-empty
    username, compared exactly."""


def duplicate_groups[Id](entries: Sequence[tuple[Id, Entry]]) -> DuplicateGroups[Id]:
    """Find entries that reuse a password or duplicate a login.

    Entries in the recycle bin are ignored.
    """
    live = [(identifier, entry) for identifier, entry in entries if not entry.is_trashed]
    logins = []
    for identifier, entry in live:
        host = normalized_host(entry.url) if entry.username else None
        if host is not None:
            logins.append((identifier, (host, entry.username)))
    return DuplicateGroups(
        _group((identifier, entry.password) for identifier, entry in live if entry.password),
        _group(logins),
    )


def _group[Id](items: Iterable[tuple[Id, Hashable]]) -> list[list[Id]]:
    groups: dict[Hashable, list[Id]] = {}
    for identifier, key in items:
        groups.setdefault(key, []).append(identifier)
    return [members for members in groups.values() if len(members) >= 2]


def normalized_host(url: str) -> str | None:
    """The host of a URL for duplicate comparison.

    The scheme, user information, port, path, query, and fragment are removed.
    The host is lowercased (ASCII), one trailing dot and a leading ``www.``
    are dropped, and IPv6 literals lose their brackets. A value without
    ``://`` is read as starting at the host. Returns ``None`` if no host
    remains or it holds whitespace or control characters.

    This is a heuristic for grouping entries only. It does not follow the URL
    parser that browsers use, so never use it for autofill, origin matching,
    or any security decision.
    """
    rest = url.strip(WHITESPACE)
    scheme, separator, after = rest.partition("://")
    if separator and scheme and _SCHEME.issuperset(scheme):
        rest = after
    for end in "/?#":
        rest = rest.partition(end)[0]
    host = rest.rpartition("@")[2]
    if host.startswith("["):
        host, bracket, _ = host[1:].partition("]")
        if not bracket:
            return None
    else:
        host = host.partition(":")[0]
    host = host.translate(_LOWER).removesuffix(".").removeprefix("www.")
    if not host or any(char in WHITESPACE or is_control(char) for char in host):
        return None
    return host
