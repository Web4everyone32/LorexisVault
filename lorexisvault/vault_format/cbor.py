"""Minimal CBOR data item heads for the fixed v1 profile.

The v1 objects have fixed layouts, so no general decoder is needed: a hostile
object cannot expand into a large value tree, and a record's secret contents
are borrowed in place.
"""

from typing import NamedTuple

from .errors import FormatError, FormatErrorKind

MAJOR_UNSIGNED = 0
MAJOR_BYTES = 2
MAJOR_TEXT = 3
MAJOR_ARRAY = 4
MAJOR_TAG = 6

_WIDTHS = {24: (1, 24), 25: (2, 0x100), 26: (4, 0x1_0000), 27: (8, 0x1_0000_0000)}

type Buffer = bytes | bytearray | memoryview


class Head(NamedTuple):
    """A decoded data item head: major type, argument, and encoded length."""

    major: int
    value: int
    length: int


def read_head(data: Buffer, offset: int = 0) -> Head:
    """Read one definite-length, minimally encoded head at ``offset``."""
    if offset >= len(data):
        raise FormatError(FormatErrorKind.TRUNCATED)
    major, info = data[offset] >> 5, data[offset] & 0x1F
    if info < 24:
        return Head(major, info, 1)
    # 28-30 are reserved and 31 is an indefinite length or break.
    if info not in _WIDTHS:
        raise FormatError(FormatErrorKind.MALFORMED)
    width, minimum = _WIDTHS[info]
    argument = data[offset + 1 : offset + 1 + width]
    if len(argument) != width:
        raise FormatError(FormatErrorKind.TRUNCATED)
    value = int.from_bytes(argument)
    if value < minimum:
        raise FormatError(FormatErrorKind.MALFORMED)
    return Head(major, value, 1 + width)


def head(major: int, value: int) -> bytes:
    """A minimally encoded head."""
    if value < 24:
        return bytes([major << 5 | value])
    for info, (width, _) in _WIDTHS.items():
        if value < 1 << (8 * width):
            return bytes([major << 5 | info]) + value.to_bytes(width)
    raise ValueError("a CBOR argument has at most 64 bits")


def unsigned(value: int) -> bytes:
    return head(MAJOR_UNSIGNED, value)


def byte_string(value: bytes) -> bytes:
    return head(MAJOR_BYTES, len(value)) + value


def text(value: str) -> bytes:
    encoded = value.encode()
    return head(MAJOR_TEXT, len(encoded)) + encoded


def array(*items: bytes) -> bytes:
    """An array of already encoded items."""
    return head(MAJOR_ARRAY, len(items)) + b"".join(items)


def versioned_pair(data: Buffer, version: int) -> int:
    """Check a ``[version, ...]`` pair and return the offset after the version.

    An unknown unsigned version is reported before anything else is decoded.
    """
    outer = read_head(data)
    if outer.major != MAJOR_ARRAY or outer.value != 2:
        raise FormatError(FormatErrorKind.MALFORMED)
    found = read_head(data, outer.length)
    if found.major != MAJOR_UNSIGNED:
        raise FormatError(FormatErrorKind.MALFORMED)
    if found.value != version:
        raise FormatError(FormatErrorKind.UNSUPPORTED_VERSION)
    return outer.length + found.length
