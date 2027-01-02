"""The process's terminal and standard input.

The hidden prompt is written here instead of using :mod:`getpass`, which
falls back to visible input, turns arrow keys into characters on Windows, and
decodes with the locale.
"""

import contextlib
import os
import sys
from typing import Protocol

from lorexisvault.crypto import SecretBuffer
from lorexisvault.utilities.text import decode_utf8


class Console(Protocol):
    """Access to the terminal and standard input. Failures are ``OSError``."""

    def stdin_is_terminal(self) -> bool:
        """Whether standard input is an interactive terminal."""

    def read_hidden(self, prompt: str) -> str:
        """Show ``prompt`` and read one line from the terminal without echo."""

    def read_line(self, prompt: str) -> str:
        """Show ``prompt`` on standard error and read one visible line."""

    def read_stdin(self, limit: int) -> SecretBuffer:
        """Read standard input to its end, stopping after ``limit`` bytes."""


class SystemConsole:
    def stdin_is_terminal(self) -> bool:
        return stdin_is_terminal()

    def read_hidden(self, prompt: str) -> str:
        return read_hidden(prompt)

    def read_line(self, prompt: str) -> str:
        sys.stderr.write(prompt)
        sys.stderr.flush()
        line = decode_utf8(sys.stdin.buffer.readline())
        if line is None:
            raise OSError("the answer is not UTF-8")
        return line

    def read_stdin(self, limit: int) -> SecretBuffer:
        buffer = SecretBuffer()
        if sys.stdin is None:
            return buffer
        while len(buffer) < limit:
            # Past the buffered reader, so the secret stays in fewer places.
            part = os.read(sys.stdin.fileno(), min(64 * 1024, limit - len(buffer)))
            if not part:
                break
            buffer += part
        return buffer


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.GetStdHandle.argtypes = [wintypes.DWORD]
    _kernel32.GetStdHandle.restype = wintypes.HANDLE
    _kernel32.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _kernel32.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _kernel32.ReadConsoleW.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]

    _STD_INPUT_HANDLE = -10 & 0xFFFFFFFF
    _ENABLE_PROCESSED_INPUT = 0x1
    _ENABLE_LINE_INPUT = 0x2
    _UNITS = 1024

    def stdin_is_terminal() -> bool:
        # ``isatty`` is also true for the null device.
        mode = wintypes.DWORD()
        handle = _kernel32.GetStdHandle(_STD_INPUT_HANDLE)
        return bool(_kernel32.GetConsoleMode(handle, ctypes.byref(mode)))

    def read_hidden(prompt: str) -> str:
        import msvcrt

        with (
            open("CONIN$", "rb", buffering=0) as source,  # noqa: PTH123 - a device
            open("CONOUT$", "w", encoding="utf-8") as screen,  # noqa: PTH123 - a device
        ):
            handle = msvcrt.get_osfhandle(source.fileno())
            mode = wintypes.DWORD()
            if not _kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                raise ctypes.WinError(ctypes.get_last_error())
            screen.write(prompt)
            screen.flush()
            # Without echo, and with the console's own line editing.
            if not _kernel32.SetConsoleMode(handle, _ENABLE_PROCESSED_INPUT | _ENABLE_LINE_INPUT):
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                return _read_console_line(handle)
            finally:
                _kernel32.SetConsoleMode(handle, mode)
                screen.write("\n")

    def _read_console_line(handle: int) -> str:
        units = (ctypes.c_ubyte * (2 * _UNITS))()
        line = SecretBuffer()
        try:
            while not line.endswith(b"\n\0"):
                count = wintypes.DWORD()
                if not _kernel32.ReadConsoleW(handle, units, _UNITS, ctypes.byref(count), None):
                    raise ctypes.WinError(ctypes.get_last_error())
                if count.value == 0:
                    raise OSError("the terminal reached its end")
                line += memoryview(units)[: 2 * count.value]
        finally:
            ctypes.memset(units, 0, ctypes.sizeof(units))
        text = None
        with contextlib.suppress(UnicodeDecodeError):
            text = str(line, "utf-16-le")
        if text is None:
            raise OSError("the line is not Unicode text")
        return text.removesuffix("\n").removesuffix("\r")

else:
    import termios

    def stdin_is_terminal() -> bool:
        return sys.stdin is not None and sys.stdin.isatty()

    def read_hidden(prompt: str) -> str:
        terminal = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
        try:
            saved = termios.tcgetattr(terminal)
            hidden = termios.tcgetattr(terminal)
            hidden[3] = hidden[3] & ~termios.ECHO | termios.ECHONL
            try:
                termios.tcsetattr(terminal, termios.TCSAFLUSH, hidden)
                os.write(terminal, prompt.encode())
                return _read_terminal_line(terminal)
            finally:
                termios.tcsetattr(terminal, termios.TCSAFLUSH, saved)
        except termios.error:
            raise OSError("the terminal refused its settings") from None
        finally:
            os.close(terminal)

    def _read_terminal_line(terminal: int) -> str:
        line = SecretBuffer()
        while not line.endswith(b"\n"):
            part = os.read(terminal, 4096)
            if not part:
                if line:
                    break
                raise OSError("the terminal reached its end")
            line += part
        text = decode_utf8(line)
        if text is None:
            raise OSError("the line is not UTF-8")
        return text.removesuffix("\n").removesuffix("\r")
