"""Lets any thread run a function on the thread that owns the windows."""

from collections.abc import Callable
from concurrent.futures import Future
from typing import Any

from PySide6.QtCore import QObject, Qt, QThread, Signal, Slot


class GuiThread(QObject):
    """Create this on the GUI thread."""

    _posted = Signal(object)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._posted.connect(self._run, Qt.ConnectionType.QueuedConnection)

    def post(self, run: Callable[[], object]) -> None:
        """Run a function there soon, without waiting for it."""
        self._posted.emit(run)

    def call[T](self, run: Callable[[], T]) -> T:
        """Run a function there and return its result."""
        if QThread.currentThread() is self.thread():
            return run()
        done: Future[T] = Future()

        def settle() -> None:
            try:
                done.set_result(run())
            except BaseException as error:
                done.set_exception(error)

        self._posted.emit(settle)
        return done.result()

    @Slot(object)
    def _run(self, run: Callable[[], Any]) -> None:
        run()
