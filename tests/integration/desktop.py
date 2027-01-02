"""A clipboard without a desktop, for the tests of the desktop application."""

from collections.abc import Callable

from lorexisvault.desktop.clipboard import Keeper, UnavailableError

from .app import FakeClock


class FakeBoard:
    def __init__(self) -> None:
        self.contents: str | None = None
        self.refuse = False
        """Refuse everything."""
        self.fail_after_set = False
        """Place the text, then report a failure."""
        self.reads = 0
        self.before_set: Callable[[], None] = lambda: None

    def holds(self, text: str | None) -> bool:
        return self.contents == text

    def _check(self) -> None:
        if self.refuse:
            raise UnavailableError

    def set(self, text: str) -> None:
        self.before_set()
        self._check()
        self.contents = text
        if self.fail_after_set:
            raise UnavailableError

    def text(self) -> str | None:
        self.reads += 1
        self._check()
        return self.contents

    def clear(self) -> None:
        self._check()
        self.contents = None


class Clipboard:
    """A keeper with the board and clock it uses."""

    def __init__(self) -> None:
        self.board = FakeBoard()
        self.clock = FakeClock()
        self.keeper = Keeper(self.board, self.clock)
