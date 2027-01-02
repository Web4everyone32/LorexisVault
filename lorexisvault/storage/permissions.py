"""An advisory check for vault files that other local users can read."""

import sys
from pathlib import Path

from lorexisvault.utilities.errors import IoKind

from .errors import io_failure, translated

if sys.platform == "win32":
    from lorexisvault.utilities.windows import file_dacl

_BROAD = {
    "Everyone": ("WD", "S-1-1-0"),
    "Authenticated Users": ("AU", "S-1-5-11"),
    "BUILTIN\\Users": ("BU", "S-1-5-32-545"),
    "BUILTIN\\Guests": ("BG", "S-1-5-32-546"),
    "Anonymous Logon": ("AN", "S-1-5-7"),
    "Interactive": ("IU", "S-1-5-4"),
}
"""Well-known broad groups, by SDDL alias and by SID string."""

_READ_MASK = 0x1 | 0x1000_0000 | 0x8000_0000
"""``FILE_READ_DATA``, ``GENERIC_ALL``, and ``GENERIC_READ``."""
_READ_CODES = {"FA", "FR", "GA", "GR", "CC"}


@translated()
def broad_access_warning(path: Path) -> str | None:
    """Report whether other local users may be able to read the file.

    This is advisory only and changes nothing: the permissions can change
    right after, and vault contents are encrypted either way.

    On Unix, any permission bit for the group or for other users is reported.
    On Windows, an allow entry that applies to the file itself and grants read
    access to a well-known broad group is reported. Deny entries are ignored,
    so the result can overstate access but never understate it for those
    groups. Access through other groups or accounts is not evaluated.
    """
    if sys.platform == "win32":
        path.lstat()
        groups = broad_readers(file_dacl(path.absolute()))
        if groups is None:
            raise io_failure(IoKind.INVALID_DATA)
        return f"readable by {', '.join(groups)}" if groups else None
    else:  # noqa: RET505 - Type checkers evaluate one branch per platform.
        mode = path.stat().st_mode & 0o777
        if mode & 0o077 == 0:
            return None
        return f"group or other users have access (mode {mode:04o}); expected 0600"


def broad_readers(sddl: str) -> list[str] | None:
    """The broad groups that an SDDL list lets read the object itself.

    Returns ``None`` if the list cannot be parsed.
    """
    if not sddl.startswith("D:"):
        return None
    # A SACL, if present, follows the DACL. SIDs never contain "S:".
    rest = sddl.removeprefix("D:").partition("S:")[0]
    found: set[str] = set()
    while "(" in rest:
        entry, closed, rest = rest.partition("(")[2].partition(")")
        fields = entry.split(";")
        if not closed or len(fields) < 6:
            return None
        kind, flags, rights, _, _, sid = fields[:6]
        # Inherit-only entries apply to children, not to this object.
        if kind in ("A", "OA", "XA", "ZA") and "IO" not in _pairs(flags) and _grants_read(rights):
            found.update(name for name, ids in _BROAD.items() if sid.upper() in ids)
    return [name for name in _BROAD if name in found]


def _pairs(text: str) -> set[str]:
    return {text[start : start + 2] for start in range(0, len(text), 2)}


def _grants_read(rights: str) -> bool:
    if rights[:2].lower() == "0x":
        try:
            return bool(int(rights, 16) & _READ_MASK)
        except ValueError:
            # An unparsable mask is treated as granting read.
            return True
    return bool(_pairs(rights) & _READ_CODES)
