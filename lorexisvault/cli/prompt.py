"""Secret input. Secrets never come from command-line arguments.

Interactive mode reads each secret with a hidden terminal prompt. With
``--passphrase-stdin``, standard input is read once and each prompt, in order,
consumes one line, including confirmation prompts. A trailing carriage return
is removed from each line. After its last prompt, and before it changes
anything or prints a result, a command calls :meth:`Prompter.ensure_consumed`,
so that unread non-empty lines are rejected instead of silently ignored.

There are no retries: a failed or mismatched prompt ends the command.
"""

from collections import deque

from lorexisvault.utilities.text import WHITESPACE, decode_utf8

from .console import Console, SystemConsole
from .errors import rejected, runtime, usage

_MAX_STDIN_BYTES = 1024 * 1024


class Prompter:
    def __init__(self, stdin_mode: bool, console: Console | None = None) -> None:
        self.stdin_mode = stdin_mode
        self._console = console or SystemConsole()
        self._lines: deque[str] | None = None

    def ensure_available(self) -> None:
        """Fail before any work if an interactive prompt would be impossible."""
        if not self.stdin_mode and not self._console.stdin_is_terminal():
            raise usage(
                "standard input is not a terminal; use --passphrase-stdin to supply secrets"
            )

    def secret(self, prompt: str, label: str) -> str:
        """Read one secret. ``label`` names the secret without its value."""
        if self.stdin_mode:
            lines = self._read_lines()
            if not lines:
                raise rejected(f"standard input ended before the {label} line")
            return lines.popleft()
        self.ensure_available()
        try:
            return self._console.read_hidden(prompt)
        except OSError:
            raise runtime("could not read the secret from the terminal") from None

    def new_secret(self, prompt: str, confirm_prompt: str, label: str) -> str:
        """Read a new secret and its confirmation, which must match."""
        first = self.secret(prompt, label)
        if self.secret(confirm_prompt, f"{label} confirmation") != first:
            raise rejected(f"the {label} and its confirmation do not match; nothing was changed")
        return first

    def confirm(self, question: str) -> bool:
        """Ask a yes or no question on an interactive terminal."""
        if self.stdin_mode or not self._console.stdin_is_terminal():
            raise usage("confirmation needs a terminal; pass --yes")
        try:
            answer = self._console.read_line(f"{question} [y/N] ")
        except OSError:
            raise runtime("could not read the confirmation") from None
        return answer.strip(WHITESPACE).lower() in ("y", "yes")

    def ensure_consumed(self) -> None:
        """Reject standard input lines that no prompt consumed.

        Empty trailing lines are accepted.
        """
        if any(self._lines or ()):
            raise rejected(
                "standard input has more lines than this command reads; "
                "nothing was changed or shown"
            )

    def ensure_no_input(self) -> None:
        """For a command that reads no secret: with ``--passphrase-stdin``,
        reject any non-empty line before the command does anything.

        A terminal is not read, because that would block.
        """
        if self.stdin_mode and not self._console.stdin_is_terminal():
            self._read_lines()
            self.ensure_consumed()

    def _read_lines(self) -> deque[str]:
        if self._lines is None:
            try:
                data = self._console.read_stdin(_MAX_STDIN_BYTES + 1)
            except OSError:
                raise runtime("could not read standard input") from None
            if len(data) > _MAX_STDIN_BYTES:
                raise usage("standard input is too large")
            self._lines = split_lines(data)
        return self._lines


def split_lines(data: bytes | bytearray) -> deque[str]:
    """Split input into lines, removing one trailing carriage return each.

    A final newline does not start another line.
    """
    text = decode_utf8(data)
    if text is None:
        raise usage("standard input is not UTF-8")
    if not text:
        return deque()
    return deque(line.removesuffix("\r") for line in text.removesuffix("\n").split("\n"))
