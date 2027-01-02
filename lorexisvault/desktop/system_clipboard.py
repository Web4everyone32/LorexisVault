"""The real clipboard, which asks histories and managers to skip the value."""

import sys

from .clipboard import Board, UnavailableError
from .gui_thread import GuiThread

if sys.platform == "win32":
    import contextlib
    import ctypes
    import time
    from collections.abc import Iterator
    from ctypes import wintypes

    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _user32.OpenClipboard.argtypes = [wintypes.HWND]
    _user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    _user32.SetClipboardData.restype = wintypes.HANDLE
    _user32.GetClipboardData.argtypes = [wintypes.UINT]
    _user32.GetClipboardData.restype = wintypes.HANDLE
    _user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
    _user32.RegisterClipboardFormatW.restype = wintypes.UINT
    _kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    _kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    _kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    _kernel32.GlobalFree.restype = wintypes.HGLOBAL
    _kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    _kernel32.GlobalLock.restype = ctypes.c_void_p
    _kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    _kernel32.GlobalSize.argtypes = [wintypes.HGLOBAL]
    _kernel32.GlobalSize.restype = ctypes.c_size_t

    _CF_UNICODETEXT = 13
    _GMEM_MOVEABLE = 2
    _PRIVATE = (
        "ExcludeClipboardContentFromMonitorProcessing",
        "CanUploadToCloudClipboard",
        "CanIncludeInClipboardHistory",
    )
    """Formats that Windows and clipboard managers look for. The first counts
    by being there, the others by the number zero."""

    @contextlib.contextmanager
    def _opened() -> Iterator[None]:
        # Another program can hold it for a moment.
        for _ in range(10):
            if _user32.OpenClipboard(None):
                break
            time.sleep(0.01)
        else:
            raise UnavailableError
        try:
            yield
        finally:
            _user32.CloseClipboard()

    def _place(kind: int, data: bytes) -> None:
        memory = _kernel32.GlobalAlloc(_GMEM_MOVEABLE, len(data))
        if not memory:
            raise UnavailableError
        target = _kernel32.GlobalLock(memory)
        if target:
            ctypes.memmove(target, data, len(data))
            _kernel32.GlobalUnlock(memory)
            if _user32.SetClipboardData(kind, memory):
                return  # The system owns the memory now.
        _kernel32.GlobalFree(memory)
        raise UnavailableError

    class WindowsBoard:
        """Uses the system calls, because Qt does not report a failure and
        works only on the GUI thread, which would then wait for other
        programs."""

        def set(self, text: str) -> None:
            with _opened():
                if not _user32.EmptyClipboard():
                    raise UnavailableError
                # Before the text, so it is never there without them.
                for name in _PRIVATE:
                    _place(_user32.RegisterClipboardFormatW(name), bytes(4))
                _place(_CF_UNICODETEXT, f"{text}\0".encode("utf-16-le", "surrogatepass"))

        def text(self) -> str | None:
            with _opened():
                if not _user32.IsClipboardFormatAvailable(_CF_UNICODETEXT):
                    return None
                memory = _user32.GetClipboardData(_CF_UNICODETEXT)
                if not memory:
                    raise UnavailableError
                source = _kernel32.GlobalLock(memory)
                if not source:
                    raise UnavailableError
                try:
                    data = ctypes.string_at(source, _kernel32.GlobalSize(memory) & ~1)
                finally:
                    _kernel32.GlobalUnlock(memory)
            return data.decode("utf-16-le", "surrogatepass").partition("\0")[0]

        def clear(self) -> None:
            with _opened():
                if not _user32.EmptyClipboard():
                    raise UnavailableError

    def system_board(_: GuiThread) -> Board:
        return WindowsBoard()

else:
    from PySide6.QtCore import QByteArray, QMimeData
    from PySide6.QtGui import QClipboard, QGuiApplication

    _PASSWORD_HINT = "x-kde-passwordManagerHint"
    """Clipboard managers look for this type with the value ``secret``."""

    class QtBoard:
        """This process serves the contents to other programs, so they are gone
        when it ends."""

        def __init__(self, gui: GuiThread) -> None:
            self._gui = gui

        def set(self, text: str) -> None:
            def place() -> bool:
                clipboard = QGuiApplication.clipboard()
                data = QMimeData()
                data.setText(text)
                data.setData(_PASSWORD_HINT, QByteArray(b"secret"))
                clipboard.setMimeData(data)
                return clipboard.ownsClipboard()

            if not self._gui.call(place):
                raise UnavailableError

        def text(self) -> str | None:
            def read() -> str | None:
                data = QGuiApplication.clipboard().mimeData(QClipboard.Mode.Clipboard)
                return data.text() if data is not None and data.hasText() else None

            return self._gui.call(read)

        def clear(self) -> None:
            self._gui.call(lambda: QGuiApplication.clipboard().clear())

    def system_board(gui: GuiThread) -> Board:
        return QtBoard(gui)
