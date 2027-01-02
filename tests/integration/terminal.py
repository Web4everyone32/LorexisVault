"""Runs a program in a real terminal: a pseudo-terminal on Unix, and a console
of its own on Windows.

On Windows this file is also the program that owns the console. It types by
writing key events into the console and reads the console's screen.
"""

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

STEP = 60.0
"""The longest one step may take, so that a broken run does not hang."""
SETTLE = 0.3
"""Between seeing a prompt and typing, so that echo is already off."""

type Steps = list[tuple[str, str]]
"""Each text to wait for, and the line to type then."""


def _play(steps: Steps, last: str, read: object, write: object) -> None:
    assert callable(read)
    assert callable(write)
    seen = 0
    for needle, answer in [*steps, (last, "")]:
        deadline = time.monotonic() + STEP
        while (at := read().find(needle, seen)) < 0:
            if time.monotonic() > deadline:
                raise TimeoutError(f"waiting for {needle!r}; the terminal showed:\n{read()}")
            time.sleep(0.02)
        seen = at + len(needle)
        if needle != last:
            time.sleep(SETTLE)
            write(answer)


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    def drive(command: list[str], steps: Steps, last: str, env: dict[str, str]) -> tuple[int, str]:
        """Run ``command``, type each answer, and wait for ``last``."""
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report"
            hidden = subprocess.STARTUPINFO(
                dwFlags=subprocess.STARTF_USESHOWWINDOW, wShowWindow=subprocess.SW_HIDE
            )
            job = json.dumps([command, steps, last])
            subprocess.run(
                [sys.executable, __file__, str(report), job],
                creationflags=subprocess.CREATE_NEW_CONSOLE,
                startupinfo=hidden,
                env=env,
                check=True,
                timeout=STEP * 3,
            )
            code, text = json.loads(report.read_text("utf-8"))
            return code, text

    class _Key(ctypes.Structure):
        _fields_ = (
            ("type", wintypes.WORD),
            ("down", wintypes.BOOL),
            ("repeat", wintypes.WORD),
            ("key", wintypes.WORD),
            ("scan", wintypes.WORD),
            ("char", wintypes.WCHAR),
            ("state", wintypes.DWORD),
        )

    def _own_console(report: Path, command: list[str], steps: Steps, last: str) -> None:
        import msvcrt

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        with (
            open("CONIN$", "rb", buffering=0) as keys,  # noqa: PTH123 - a device
            open("CONOUT$", "wb", buffering=0) as out,  # noqa: PTH123 - a device
        ):
            source = wintypes.HANDLE(msvcrt.get_osfhandle(keys.fileno()))
            screen = wintypes.HANDLE(msvcrt.get_osfhandle(out.fileno()))
            size = 120 * 200

            def read() -> str:
                cells = ctypes.create_unicode_buffer(size)
                count = wintypes.DWORD()
                origin = wintypes._COORD(0, 0)
                kernel32.ReadConsoleOutputCharacterW(
                    screen, cells, size, origin, ctypes.byref(count)
                )
                return "".join(cells[: count.value])

            def write(line: str) -> None:
                for char in f"{line}\r":
                    for down in (True, False):
                        event = _Key(1, down, 1, 0, 0, char, 0)
                        sent = wintypes.DWORD()
                        assert kernel32.WriteConsoleInputW(
                            source, ctypes.byref(event), 1, ctypes.byref(sent)
                        )

            child = subprocess.Popen(command)
            try:
                _play(steps, last, read, write)
                code = child.wait(STEP)
            except TimeoutError as error:
                child.kill()
                report.write_text(json.dumps([-1, str(error)]), "utf-8")
                return
            report.write_text(json.dumps([code, read()]), "utf-8")

    if __name__ == "__main__":
        try:
            _own_console(Path(sys.argv[1]), *json.loads(sys.argv[2]))
        except Exception as error:
            Path(sys.argv[1]).write_text(json.dumps([-1, repr(error)]), "utf-8")

else:
    import pty
    import threading

    def drive(command: list[str], steps: Steps, last: str, env: dict[str, str]) -> tuple[int, str]:
        """Run ``command``, type each answer, and wait for ``last``."""
        ours, theirs = pty.openpty()
        child = subprocess.Popen(
            command,
            stdin=theirs,
            stdout=theirs,
            stderr=theirs,
            env=env,
            start_new_session=True,
            # The prompt opens /dev/tty, so the terminal has to control the child.
            preexec_fn=lambda: os.close(os.open(os.ttyname(0), os.O_RDWR)),
        )
        os.close(theirs)
        shown = bytearray()

        def copy() -> None:
            while True:
                try:
                    part = os.read(ours, 4096)
                except OSError:  # The child closed the terminal.
                    return
                if not part:
                    return
                shown.extend(part)

        reader = threading.Thread(target=copy)
        reader.start()

        def read() -> str:
            return shown.decode("utf-8", "replace")

        try:
            _play(steps, last, read, lambda line: os.write(ours, f"{line}\n".encode()))
            code = child.wait(STEP)
        finally:
            child.kill()
            child.wait()
            reader.join(STEP)
            os.close(ours)
        return code, read()
