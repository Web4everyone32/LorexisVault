"""What needs the desktop of the signed-in user.

These run only in CI, because they replace the contents of the clipboard.
"""

import os
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("CI") != "true", reason="only in CI")


def python(script: str) -> str:
    """Run a script in a process of its own and return what it printed."""
    environment = {name: value for name, value in os.environ.items() if name != "QT_QPA_PLATFORM"}
    done = subprocess.run(
        [sys.executable, "-c", script],
        env=environment,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


if sys.platform == "win32":
    CLIPBOARD = """
import ctypes
from lorexisvault.desktop import system_clipboard as system
board = system.WindowsBoard()
for text in ("synthetic \\u00e9 \\U0001f511", "before\\0after", ""):
    board.set(text)
    assert board.text() == text.partition("\\0")[0], ascii(board.text())
present = system._user32.IsClipboardFormatAvailable
for name in system._PRIVATE:
    assert present(system._user32.RegisterClipboardFormatW(name)), name
with system._opened():
    for name in system._PRIVATE[1:]:
        memory = system._user32.GetClipboardData(system._user32.RegisterClipboardFormatW(name))
        assert ctypes.string_at(system._kernel32.GlobalLock(memory), 4) == bytes(4)
        system._kernel32.GlobalUnlock(memory)
board.clear()
assert board.text() is None
print("ok")
"""
    PROTECTION = """
import ctypes
from ctypes import wintypes
from PySide6.QtWidgets import QApplication
from lorexisvault.desktop import app, bridge, window
app._prepare_engine()
application = QApplication(["test"])
made = window.Window(app.INTERFACE, bridge.Bridge())
made.show()
value = wintypes.DWORD()
read = ctypes.WinDLL("user32").GetWindowDisplayAffinity
for hide, expected in ((True, 0x11), (False, 0), (True, 0x11)):
    made.protect(hide)
    assert read(ctypes.c_void_p(int(made.winId())), ctypes.byref(value))
    assert value.value == expected, hex(value.value)
made.dispose()
print("ok")
app.end_process(0)
"""

    def test_windows_hides_the_window_from_captures() -> None:
        assert python(PROTECTION) == "ok"

else:
    CLIPBOARD = """
import threading
from PySide6.QtWidgets import QApplication
from lorexisvault.desktop.gui_thread import GuiThread
from lorexisvault.desktop.system_clipboard import _PASSWORD_HINT, QtBoard
application = QApplication(["test"])
gui = GuiThread()
board = QtBoard(gui)
def use():
    try:
        for text in ("synthetic \\u00e9 \\U0001f511", "another"):
            board.set(text)
            assert board.text() == text
        data = gui.call(lambda: application.clipboard().mimeData().data(_PASSWORD_HINT))
        assert bytes(data.data()) == b"secret"
        board.clear()
        assert not board.text()
        print("ok", flush=True)
    finally:
        gui.post(application.quit)
threading.Thread(target=use).start()
application.exec()
"""


def test_the_system_clipboard() -> None:
    assert python(CLIPBOARD) == "ok"
