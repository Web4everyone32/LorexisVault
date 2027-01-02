"""The one object that the page can reach, over Qt WebChannel.

It has one method and two signals, all of plain text. What a command is and
what it accepts is decided in :mod:`.commands`.
"""

import contextlib
import json
import threading

from PySide6.QtCore import QObject, Signal, Slot

from lorexisvault.application import LockReason

from .commands import Commands
from .shell import Notice


class Bridge(QObject):
    replied = Signal(int, bool, str)
    """The call's number, whether it succeeded, and its result or error."""
    happened = Signal(str, str)
    """The event's name and its value."""

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.commands: Commands | None = None
        """Set before the page loads."""

    @Slot(int, str, str)
    def call(self, number: int, command: str, arguments: str) -> None:
        """Run a command on a thread of its own and reply when it is done."""

        def run() -> None:
            assert self.commands is not None
            self.replied.emit(number, *self.commands.call(command, arguments))

        threading.Thread(target=run, name=command[:32], daemon=True).start()

    def notify(self, notice: Notice) -> None:
        """Tell the page about something it did not ask for."""
        name = "session-locked" if isinstance(notice, LockReason) else "clipboard-clear"
        # Qt lets a page delete the objects it can reach. Nobody is left to
        # tell then, and locking must go on.
        with contextlib.suppress(RuntimeError):
            self.happened.emit(name, json.dumps(notice.value))
