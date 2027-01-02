"""The entry point of ``lvault``."""

import io
import os
import sys
from collections.abc import Callable, Sequence
from typing import NoReturn

from lorexisvault import __version__

from . import entry_commands, vault_commands
from .context import Context
from .errors import CliError, Exit, translated, unsupported, usage
from .parser import Parsed, parse, parse_command
from .specs import BY_NAME, GLOBAL, MAIN_HELP, CommandSpec, Opt

type Command = Callable[[Context, Parsed], None]


def _version(_: Context, __: Parsed) -> None:
    print(f"lvault {__version__}")


_COMMANDS: dict[str, Command] = {
    "init": vault_commands.init,
    "unlock": vault_commands.unlock,
    "lock": vault_commands.lock,
    "status": vault_commands.status,
    "add": entry_commands.add,
    "get": entry_commands.get,
    "list": entry_commands.list_,
    "search": entry_commands.search,
    "edit": entry_commands.edit,
    "remove": entry_commands.remove,
    "trash": entry_commands.trash,
    "untrash": entry_commands.untrash,
    "empty-trash": entry_commands.empty_trash,
    "history": entry_commands.history,
    "duplicates": entry_commands.duplicates,
    "generate": entry_commands.generate,
    "backup": vault_commands.backup,
    "export": vault_commands.export,
    "verify-package": vault_commands.verify_recovery,
    "restore": vault_commands.restore,
    "change-password": vault_commands.change_password,
    "rotate-key": vault_commands.rotate_key,
    "config": vault_commands.config,
    "doctor": vault_commands.doctor,
    "completions": vault_commands.completions,
    "version": _version,
}

_NO_SECRET = {"generate", "status", "config", "doctor", "lock", "version", "completions"}
"""Commands that never prompt for a secret."""

_BEFORE_COMMAND = (GLOBAL[0], Opt("--passphrase-stdin", repeatable=True))
"""Options accepted before the command name."""


@translated()
def execute(args: Sequence[str]) -> None:
    """Run one command line. Failures raise :class:`CliError`."""
    if not args or list(args) in (["-h"], ["--help"]):
        print(MAIN_HELP)
        return
    if list(args) in (["-V"], ["--version"]):
        print(f"lvault {__version__}")
        return
    shared = parse(args, _BEFORE_COMMAND, len(args), interspersed=False)
    if not shared.positionals:
        raise unsupported()
    name, *rest = shared.positionals
    if name == "help":
        _help(rest)
        return
    spec = _spec(name)
    parsed = parse_command(spec, rest)
    vault = shared.raw("--vault")
    if vault is not None and parsed.has("--vault"):
        raise usage("--vault given more than once")
    if parsed.has("--help"):
        if len(rest) != 1:
            raise usage("--help takes no other arguments")
        print(spec.help)
        return
    with Context(parsed, vault, shared.has("--passphrase-stdin")) as context:
        if name in _NO_SECRET:
            # A line on standard input is a mistake; refuse it before any effect.
            context.prompter.ensure_no_input()
        _COMMANDS[name](context, parsed)


def _spec(name: str) -> CommandSpec:
    spec = BY_NAME.get(name)
    if spec is None:
        raise unsupported()
    return spec


def _help(names: list[str]) -> None:
    if len(names) > 1:
        raise unsupported()
    print(_spec(names[0]).help if names else MAIN_HELP)


def main(args: Sequence[str]) -> int:
    """Run one command line and return its exit code."""
    for stream in (sys.stdout, sys.stderr):
        # Scripts read the output, so it is the same on every platform.
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace", newline="\n")
    try:
        execute(args)
        sys.stdout.flush()
    except CliError as error:
        sys.stdout.flush()
        print(error.message, file=sys.stderr)
        return error.code
    except KeyboardInterrupt:
        return 130
    except OSError:
        # The reader of the output went away. Nothing more can be written.
        _discard_output()
        return Exit.RUNTIME
    except Exception:
        print("an internal error occurred", file=sys.stderr)
        return Exit.RUNTIME
    return Exit.OK


def _discard_output() -> None:
    with open(os.devnull, "wb") as null:  # noqa: PTH123 - a device
        os.dup2(null.fileno(), sys.stdout.fileno())


def run() -> NoReturn:
    sys.exit(main(sys.argv[1:]))
