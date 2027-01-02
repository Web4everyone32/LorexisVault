"""Escaping of stored values and paths before they reach a terminal."""

import os
from pathlib import Path

from lorexisvault.utilities.text import is_control

_NAMED = {"\t": "\\t", "\n": "\\n", "\r": "\\r"}
_INVISIBLE = frozenset(
    (
        0x00AD,
        0x061C,
        0x180E,
        *range(0x200B, 0x2010),
        *range(0x2028, 0x202F),
        *range(0x2060, 0x206A),
        0xFEFF,
        *range(0xFFF9, 0xFFFC),
    )
)


def is_invisible_format(char: str) -> bool:
    """Whether a character reorders or hides text: bidirectional controls,
    zero-width characters, separators, and the byte order mark."""
    return ord(char) in _INVISIBLE


def display(text: str, keep: str = "") -> str:
    """Escape control and invisible characters, so stored data cannot emit
    terminal control sequences or be shown as something else."""
    return "".join(
        _NAMED.get(char) or f"\\u{{{ord(char):x}}}"
        if char not in keep and (is_control(char) or is_invisible_format(char))
        else char
        for char in text
    )


def display_lines(text: str) -> str:
    """Like :func:`display`, but keeps tabs and line breaks for notes."""
    return display(text, keep="\n\t")


def path_text(path: Path) -> str:
    """A path as text, escaped like :func:`display`."""
    return display(os.fsencode(path).decode("utf-8", "replace"))
