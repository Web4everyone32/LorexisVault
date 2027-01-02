"""Argument parsing with Click. Option values are never echoed in errors.

Click's own messages quote the input, which could be a secret typed in the
wrong place, so every one of them is replaced by a fixed text. Its completion
and wildcard expansion are not used.
"""

from collections.abc import Sequence
from typing import Any

import click

from lorexisvault.utilities.text import encode_utf8

from .errors import CliError, unsupported, usage
from .specs import GLOBAL, CommandSpec, Opt


class Parsed:
    """Parsed options and positional arguments of one command."""

    def __init__(self, options: dict[str, tuple[str, ...]], positionals: tuple[str, ...]) -> None:
        self._options = options
        self.positionals = positionals

    def has(self, name: str) -> bool:
        return name in self._options

    def raw(self, name: str) -> str | None:
        """An option's value, which can hold bytes that are not UTF-8."""
        values = self._options.get(name)
        return values[-1] if values else None

    def value(self, name: str) -> str | None:
        """The UTF-8 value of an option, if present."""
        values = self.values(name)
        return values[-1] if values else None

    def values(self, name: str) -> list[str]:
        """Every UTF-8 value of a repeatable option, in order."""
        return [_utf8(value, name) for value in self._options.get(name, ())]

    def positional(self, index: int, what: str) -> str | None:
        """The positional argument at ``index`` as UTF-8."""
        if index >= len(self.positionals):
            return None
        return _utf8(self.positionals[index], f"the {what}")

    def exclusive(self, first: str, second: str) -> None:
        """Reject options that cannot be combined."""
        if self.has(first) and self.has(second):
            raise usage(f"{first} and {second} cannot be combined")


def _utf8(value: str, what: str) -> str:
    if encode_utf8(value) is None:
        raise usage(f"{what} must be UTF-8")
    return value


def _option(option: Opt) -> click.Option:
    names = [option.key, option.name, *(["-h"] if option.name == "--help" else [])]
    if option.takes_value:
        # Always collected, so that a repeated option can be refused.
        return click.Option(names, multiple=True, type=click.UNPROCESSED)
    return click.Option(names, count=True)


def parse(
    args: Sequence[str],
    options: Sequence[Opt],
    max_positionals: int,
    *,
    interspersed: bool = True,
) -> Parsed:
    """Parse arguments against ``options``.

    Accepts ``--name value``, ``--name=value``, and ``--`` to end options.
    Without ``interspersed``, everything after the first positional argument
    is positional too.
    """
    known = {option.name: option for option in options}
    command = click.Command(
        "lvault",
        params=[
            *map(_option, options),
            click.Argument(["positionals"], nargs=-1, type=click.UNPROCESSED),
        ],
        add_help_option=False,
        context_settings={"allow_interspersed_args": interspersed},
    )
    failure: CliError
    try:
        params: dict[str, Any] = command.make_context("lvault", list(args)).params
    except click.BadOptionUsage as error:
        option = known.get(error.option_name)
        if option is None:
            failure = unsupported()
        else:
            need = "needs a value" if option.takes_value else "takes no value"
            failure = usage(f"{option.name} {need}")
    except click.ClickException:
        failure = unsupported()
    else:
        return _collect(params, options, max_positionals)
    # Outside the handler, because Click's error quotes the input.
    raise failure


def _collect(params: dict[str, Any], options: Sequence[Opt], max_positionals: int) -> Parsed:
    found: dict[str, tuple[str, ...]] = {}
    for option in options:
        given = params[option.key]
        count = len(given) if option.takes_value else given
        if count > 1 and not option.repeatable:
            raise usage(f"{option.name} given more than once")
        if count:
            found[option.name] = given if option.takes_value else ()
    positionals: tuple[str, ...] = params["positionals"]
    if len(positionals) > max_positionals:
        raise usage("too many arguments")
    return Parsed(found, positionals)


def parse_command(spec: CommandSpec, args: Sequence[str]) -> Parsed:
    return parse(args, (*spec.options, *GLOBAL), spec.positionals)
