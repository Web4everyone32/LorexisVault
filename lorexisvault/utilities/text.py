"""Character classes and strict UTF-8 conversion."""

WHITESPACE = (
    "\t\n\v\f\r \x85\xa0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000"
)
"""The Unicode ``White_Space`` characters. ``str.isspace`` accepts more."""


def is_control(char: str) -> bool:
    """Whether a character is in Unicode category Cc."""
    code = ord(char)
    return code < 0x20 or 0x7F <= code < 0xA0


def encode_utf8(value: str) -> bytes | None:
    """The UTF-8 bytes, or ``None`` if the text holds a lone surrogate.

    The failure is not raised, because the standard exception carries the
    text, which may be a secret.
    """
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        return None


def decode_utf8(value: bytes | bytearray | memoryview) -> str | None:
    """The text, or ``None`` if the bytes are not valid UTF-8."""
    try:
        return str(value, "utf-8")
    except UnicodeDecodeError:
        return None
