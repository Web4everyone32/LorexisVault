"""Puts values on a clipboard and removes them again.

The clipboard is cleared only while it still holds a value written here. To
know that, :class:`Keeper` keeps a keyed hash of the value, not the value.
"""

import enum
import hmac
import secrets
from dataclasses import dataclass, replace
from typing import Protocol

from lorexisvault.application import Clock


class UnavailableError(Exception):
    """The clipboard refused an operation, for example because another program
    holds it open. Trying again may work."""


class Board(Protocol):
    """The operating system clipboard. Tests supply their own.

    Every method raises :class:`UnavailableError` if it fails.
    """

    def set(self, text: str) -> None:
        """Replace the contents."""

    def text(self) -> str | None:
        """The current text, or ``None`` if there is something else."""

    def clear(self) -> None:
        """Leave the clipboard empty."""


class Cleared(enum.Enum):
    """What an attempt to clear found."""

    NOTHING = "nothing"
    """Nothing of ours was waiting to be cleared."""
    REMOVED = "removed"
    """Our value was there and is gone."""
    REPLACED = "replaced"
    """Our value was not found: the clipboard is empty, holds something else,
    or cannot be read as text."""
    FAILED = "failed"
    """The clipboard could not be used. The value stays due."""


@dataclass(frozen=True, slots=True)
class _Pending:
    prints: tuple[bytes, ...]
    """Hashes of the values that may be on the clipboard. There is more than
    one only after a failed copy."""
    monotonic: float
    wall: float
    limit: float


class Keeper:
    """Not safe for threads; :class:`~.shell.Shell` holds a lock around it."""

    def __init__(self, board: Board, clock: Clock) -> None:
        self._board = board
        self._clock = clock
        self._key = secrets.token_bytes(32)
        self._pending: _Pending | None = None

    def copy(self, text: str, limit: float) -> None:
        """Copy ``text`` and clear it after ``limit`` seconds.

        A newer copy restarts the time.
        """
        prints: tuple[bytes, ...] = (self._print(text),)
        failed = False
        try:
            self._board.set(text)
        except UnavailableError:
            # The text may have been placed before the failure, and an older
            # value may still be there. Remove whichever it is.
            failed = True
            prints += self._pending.prints if self._pending else ()
        self._pending = _Pending(prints, self._clock.monotonic(), self._clock.wall(), limit)
        if failed:
            self.clear()
            raise UnavailableError

    def tick(self) -> Cleared:
        """Clear the clipboard if the limit has passed."""
        pending = self._pending
        if pending is None:
            return Cleared.NOTHING
        # The wall clock counts time asleep, which the other one may not.
        awake = self._clock.monotonic() - pending.monotonic
        elapsed = self._clock.wall() - pending.wall
        return self.clear() if max(awake, elapsed) >= pending.limit else Cleared.NOTHING

    def clear(self) -> Cleared:
        """Clear the clipboard now if it still holds a value written here.

        The check and the clearing are separate steps for the system, so a
        program that writes between them loses its text.
        """
        pending, self._pending = self._pending, None
        if pending is None:
            return Cleared.NOTHING
        try:
            text = self._board.text()
            if text is None or self._print(text) not in pending.prints:
                return Cleared.REPLACED
            self._board.clear()
        except UnavailableError:
            self._pending = replace(pending, limit=0)
            return Cleared.FAILED
        return Cleared.REMOVED

    def _print(self, text: str) -> bytes:
        # Windows ends clipboard text at the first NUL, so only the part
        # before it can be compared.
        kept = text.partition("\0")[0]
        return hmac.digest(self._key, kept.encode("utf-8", "surrogatepass"), "sha256")
