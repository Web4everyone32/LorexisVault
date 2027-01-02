"""Strict conversion between model values and JSON.

Decoding accepts exactly what the types say: no unknown or repeated names, no
missing values without a default, no numbers in place of booleans, and no text
that is not valid Unicode. Failures carry none of the input, because it can
hold secrets.
"""

import enum
import json
import types
import typing
from dataclasses import MISSING, fields, is_dataclass
from functools import cache
from typing import Any, NoReturn, TypeAliasType

from lorexisvault.utilities.text import encode_utf8

from .model import CustomRef, FieldRef, HistoryRef, PlainField, SecretEdit, SecretText

MAX_INTEGER = (1 << 64) - 1


class WireError(ValueError):
    """The JSON text or value was rejected. Carries no part of it."""

    def __init__(self) -> None:
        super().__init__("malformed value")


def _refuse(_: object) -> NoReturn:
    raise WireError


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    made = dict(pairs)
    if len(made) != len(pairs):
        raise WireError
    return made


def parse_json(text: str) -> Any:
    """Parse JSON without repeated names or values outside the standard."""
    # The standard error carries the document, so it is not chained.
    try:
        return json.loads(text, object_pairs_hook=_unique, parse_constant=_refuse)
    except (ValueError, RecursionError):
        pass
    raise WireError


def camel(name: str) -> str:
    first, *rest = name.split("_")
    return first + "".join(map(str.capitalize, rest))


def encode(value: object) -> Any:
    """The JSON value of a model value. A secret becomes plain text."""
    match value:
        case None | bool() | int() | str():
            return value
        case enum.Enum():
            return value.value
        case SecretText():
            return value.expose()
        case list():
            return [encode(item) for item in value]
        case _ if is_dataclass(value):
            return {camel(item.name): encode(getattr(value, item.name)) for item in fields(value)}
    raise TypeError(type(value).__name__)


def decode[T](kind: type[T], value: Any) -> T:
    """Build a value of a model type, or raise :class:`WireError`."""
    decoded: T = _decode(kind, value)
    return decoded


def _decode(kind: Any, value: Any) -> Any:
    if kind is FieldRef:
        return _field_ref(value)
    if kind is SecretEdit:
        return _secret_edit(value)
    if isinstance(kind, TypeAliasType):
        return _decode(kind.__value__, value)
    origin = typing.get_origin(kind)
    if origin is types.UnionType:
        (inner,) = (option for option in typing.get_args(kind) if option is not types.NoneType)
        return None if value is None else _decode(inner, value)
    if origin is list:
        (inner,) = typing.get_args(kind)
        return [_decode(inner, item) for item in _typed(list, value)]
    if kind is int:
        number = _typed(int, value)
        return number if 0 <= number <= MAX_INTEGER else _refuse(number)
    if kind is bool:
        return _typed(bool, value)
    if kind is str:
        return _text(value)
    if kind is SecretText:
        return SecretText(_text(value))
    if is_dataclass(kind):
        return _record(kind, value)
    return _member(kind, value)


def _typed[T](kind: type[T], value: Any) -> T:
    # Not ``isinstance``, because a boolean is an integer in Python.
    if type(value) is not kind:
        raise WireError
    return value


def _text(value: Any) -> str:
    text = _typed(str, value)
    if encode_utf8(text) is None:
        raise WireError
    return text


def _member(kind: type[enum.Enum], value: Any) -> enum.Enum:
    text = _text(value)
    member = next((member for member in kind if member.value == text), None)
    return member if member else _refuse(text)


@cache
def _layout(kind: Any) -> dict[str, tuple[str, Any, bool]]:
    hints = typing.get_type_hints(kind)
    return {
        camel(item.name): (
            item.name,
            hints[item.name],
            item.default is MISSING and item.default_factory is MISSING,
        )
        for item in fields(kind)
    }


def _record(kind: Any, value: Any) -> Any:
    layout = _layout(kind)
    given = _typed(dict, value)
    if not given.keys() <= layout.keys():
        raise WireError
    if any(required and name not in given for name, (_, _, required) in layout.items()):
        raise WireError
    return kind(**{layout[name][0]: _decode(layout[name][1], item) for name, item in given.items()})


def _tagged(value: Any, tag: str) -> tuple[str, dict[str, Any]]:
    rest = dict(_typed(dict, value))
    return _text(rest.pop(tag, None)), rest


def _field_ref(value: Any) -> PlainField | CustomRef | HistoryRef:
    kind, rest = _tagged(value, "kind")
    if kind == "custom":
        return decode(CustomRef, rest)
    if kind == "history":
        return decode(HistoryRef, rest)
    return decode(PlainField, kind) if not rest else _refuse(rest)


def _secret_edit(value: Any) -> SecretText | None:
    action, rest = _tagged(value, "action")
    if action == "keep" and not rest:
        return None
    if action == "set" and rest.keys() == {"value"}:
        return SecretText(_text(rest["value"]))
    raise WireError
