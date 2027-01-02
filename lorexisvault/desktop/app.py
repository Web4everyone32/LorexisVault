"""Starts the application, its timers, and its orderly end."""

import os
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import NoReturn

from PySide6.QtCore import QCoreApplication, QStandardPaths, Qt, QTimer
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication, QMessageBox

from lorexisvault import __version__
from lorexisvault.application import Service, Settings, SystemClock

from .bridge import Bridge
from .clipboard import Keeper
from .commands import Commands
from .dialogs import NativeDialogs
from .gui_thread import GuiThread
from .shell import Shell
from .system_clipboard import system_board
from .window import Window, register_scheme

IDENTIFIER = "io.github.web4everyone32.lorexisvault"
"""Names the settings directory, which earlier versions used too."""

_INTERVAL = 1.0
_PATIENCE_MS = 2500
"""How long closing may wait for a clipboard that another program holds."""


def settings_directory() -> Path:
    """``%APPDATA%`` on Windows, and the XDG directory on Linux."""
    location = QStandardPaths.StandardLocation.GenericConfigLocation
    if sys.platform == "win32":
        base = os.environ.get("APPDATA")
    else:
        base = QStandardPaths.writableLocation(location)
    if not base:
        raise RuntimeError("there is no directory for settings")
    return Path(base) / IDENTIFIER


_ROOT = Path(__file__).parents[2]
_PACKAGED = bool(getattr(sys, "frozen", False))
INTERFACE = _ROOT / ("interface" if _PACKAGED else "apps/desktop/dist")
"""The built interface, in a package or in a checkout."""
_ICONS = _ROOT / ("icons" if _PACKAGED else "apps/desktop/icons")


def _every_second(name: str, run: Callable[[], object]) -> None:
    def rounds() -> None:
        while True:
            time.sleep(_INTERVAL)
            try:
                run()
            except Exception:  # noqa: S112 - must survive a defect in one round
                continue

    threading.Thread(target=rounds, name=name, daemon=True).start()


def _background(run: Callable[[], object]) -> None:
    threading.Thread(target=run, daemon=True).start()


class App:
    """Connects the window to the vault."""

    def __init__(self) -> None:
        self.gui = GuiThread()
        self.bridge = Bridge()
        clock = SystemClock()
        self.shell = Shell(
            Service(settings_directory(), clock),
            Keeper(system_board(self.gui), clock),
            self.bridge.notify,
        )
        self.window = Window(INTERFACE, self.bridge)
        self.bridge.commands = Commands(
            self.shell, NativeDialogs(self.gui, self.window), self._protect
        )
        self.window.on_lock = self._lock_if_asked
        self.window.on_close = self._close
        self._ending = False

    def start(self) -> None:
        self.window.protect(self.shell.settings.hide_from_capture)
        self.window.load()
        self.window.show()
        # They are separate because the clipboard can wait for another
        # program, and automatic locking must not.
        _every_second("clipboard", self.shell.tend_clipboard)
        _every_second("auto-lock", self._poll)

    def _protect(self, settings: Settings) -> None:
        self.gui.call(lambda: self.window.protect(settings.hide_from_capture))

    def _poll(self) -> None:
        self.shell.poll()
        if self.shell.settings.lock_on_minimize:
            self.gui.post(self._lock_if_minimized)

    def _lock_if_minimized(self) -> None:
        """Lock if the window is minimized and the user asked for that.

        Wayland does not tell a window that it was minimized. There only the
        idle limit locks.
        """
        if self.window.isMinimized():
            self._lock_if_asked()

    def _lock_if_asked(self) -> None:
        if self.shell.settings.lock_on_minimize and self.shell.unlocked:
            # Away from this thread, because clearing the clipboard can wait
            # for another program.
            _background(self.shell.lock)

    def _close(self) -> bool:
        """Lock and clear the clipboard while the window is already hidden."""
        if self._ending:
            return True
        self._ending = True
        self.window.hide()

        def finish() -> None:
            try:
                self.shell.shut_down()
            finally:
                self.gui.post(QCoreApplication.quit)

        _background(finish)
        QTimer.singleShot(_PATIENCE_MS, QCoreApplication.quit)
        return False

    def end_session(self) -> None:
        """The user logs off. The window must then close without delay."""
        self._ending = True
        self.shell.service.lock()
        _background(self.shell.shut_down)


def clean_environment() -> None:
    """Drop variables that would open the page to other programs, such as the
    remote debugging port."""
    for name in [name for name in os.environ if name.upper().startswith("QTWEBENGINE")]:
        del os.environ[name]


def _prepare_engine() -> None:
    """Set up what must be in place before the application object exists.

    The interface needs no network. The page policy and the request filter do
    not cover every way to open a connection, so no name or address resolves.
    """
    os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = (
        '--host-resolver-rules="MAP * ~NOTFOUND" '
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"
    )
    # Otherwise Qt makes a folder for compiled graphics programs. On Windows it is
    # inside the default installation folder, which could then not be removed.
    QCoreApplication.setAttribute(Qt.ApplicationAttribute.AA_DisableShaderDiskCache)
    register_scheme()


def start(arguments: list[str]) -> int:
    """Run the application until its window closes."""
    _prepare_engine()
    application = QApplication(arguments)
    application.setApplicationName("LorexisVault")
    application.setApplicationVersion(__version__)
    application.setDesktopFileName("lorexis-vault")
    application.setQuitOnLastWindowClosed(False)
    icon = "icon.ico" if sys.platform == "win32" else "icon.png"
    application.setWindowIcon(QIcon(str(_ICONS / icon)))
    try:
        app = App()
        app.start()
    except Exception:
        if sys.platform == "win32":
            QMessageBox.critical(None, "LorexisVault", "LorexisVault could not start.")
        return 1
    application.commitDataRequest.connect(
        lambda _: app.end_session(), Qt.ConnectionType.DirectConnection
    )
    status = application.exec()
    app.shell.service.lock()
    app.window.dispose()
    return status


def end_process(status: int) -> NoReturn:
    """End at once, without waiting for threads that another program blocks."""
    for stream in (sys.stdout, sys.stderr):
        if stream is not None:
            stream.flush()
    if sys.platform == "win32":
        import ctypes

        # An ordinary exit unloads the browser engine under its own threads.
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        kernel32.TerminateProcess(ctypes.c_void_p(kernel32.GetCurrentProcess()), status)
    os._exit(status)


def run() -> None:
    """The entry point of the packaged application."""
    clean_environment()
    # A traceback can quote the data that caused it.
    sys.excepthook = lambda *_: None
    threading.excepthook = lambda _: None
    end_process(start(sys.argv[:1]))
