"""Hidden prompts and confirmations in a real terminal.

Results are checked through what the terminal showed and, for changes, by
reading the vault afterwards.
"""

from pathlib import Path

import pytest

from .cli import COMMAND, MINIMUM, PASSPHRASE, Sandbox, box, process_environment, ready
from .terminal import Steps, drive

__all__ = ["box", "ready"]

WRONG = "synthetic-tty-wrong-passphrase"
ENTRY_PASSWORD = "synthetic-tty-entry-pässword"
VAULT: tuple[str, str] = ("Vault passphrase:", PASSPHRASE)
NEW: tuple[str, str] = ("New vault passphrase:", PASSPHRASE)


def in_terminal(box: Sandbox, args: list[str], steps: Steps, last: str, code: int) -> str:
    """Run a command and require that no typed secret was echoed."""
    command = [*COMMAND, "--vault", str(box.vault), *args]
    found, text = drive(command, steps, last, process_environment(box.dir))
    assert found == code, text
    for _, answer in steps:
        assert len(answer) < 5 or answer not in text
    return text


def test_hidden_prompts_create_and_unlock_without_echo(box: Sandbox) -> None:
    confirm = ("Confirm new vault passphrase:", PASSPHRASE)
    in_terminal(box, ["init", *MINIMUM], [NEW, confirm], "Created an empty vault", 0)
    assert box.vault.is_file()
    in_terminal(box, ["unlock"], [VAULT], "verified 0 entries", 0)
    in_terminal(box, ["unlock"], [("Vault passphrase:", WRONG)], "could not unlock", 3)


def test_an_entry_password_is_typed_hidden_and_shown_on_request(ready: Sandbox) -> None:
    steps: Steps = [
        VAULT,
        ("Entry password (empty for none):", ENTRY_PASSWORD),
        ("Confirm entry password:", ENTRY_PASSWORD),
    ]
    in_terminal(ready, ["add", "Mail"], steps, "Added entry", 0)
    assert ready.plain("get", "Mail", "--field", "password").out == f"{ENTRY_PASSWORD}\n"
    in_terminal(ready, ["get", "Mail", "--field", "password"], [VAULT], ENTRY_PASSWORD, 0)


def test_a_mismatched_confirmation_creates_nothing(box: Sandbox) -> None:
    steps: Steps = [NEW, ("Confirm new vault passphrase:", WRONG)]
    in_terminal(box, ["init", *MINIMUM], steps, "do not match", 2)
    assert not box.vault.exists()


@pytest.mark.parametrize(("answer", "kept"), [("n", True), ("yes", False)])
def test_the_question_reads_a_visible_answer(ready: Sandbox, answer: str, kept: bool) -> None:
    ready.add("Mail", "")
    last = "Nothing was removed." if kept else "to the trash"
    in_terminal(ready, ["remove", "Mail"], [VAULT, ("[y/N]", answer)], last, 0)
    assert ("Mail" in ready.plain("list").out) is kept
    assert ("Mail" in ready.plain("trash").out) is not kept


def test_emptying_the_trash_asks_before_deleting(ready: Sandbox) -> None:
    ready.add("Mail", "")
    ready.plain("remove", "Mail", "--yes")
    steps: Steps = [VAULT, ("This cannot be undone. [y/N]", "y")]
    in_terminal(ready, ["empty-trash"], steps, "Permanently deleted 1 entries", 0)
    assert ready.plain("trash").out == ""
    assert "verified 0 entries" in ready.plain("unlock").out


def test_a_closed_output_is_not_an_internal_error(tmp_path: Path) -> None:
    import subprocess

    with subprocess.Popen(
        [*COMMAND, "--help"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=process_environment(tmp_path),
    ) as child:
        assert child.stdout is not None
        assert child.stderr is not None
        child.stdout.close()
        assert child.stderr.read() == b""
