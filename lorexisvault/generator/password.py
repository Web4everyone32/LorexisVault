"""Password generation.

Each character is drawn uniformly from the selected alphabet by rejection
sampling: a random byte ``b`` is accepted only when ``b < 256 - 256 % n``, so
``b % n`` has no modulo bias. A password missing any selected class is
discarded whole and drawn again, which keeps the result uniform over all
passwords that contain every selected class.
"""

import enum
from collections.abc import Callable
from dataclasses import dataclass

from lorexisvault.crypto import random_bytes
from lorexisvault.utilities.errors import KindError

MIN_GENERATED_LENGTH = 8
MAX_GENERATED_LENGTH = 128
DEFAULT_GENERATED_LENGTH = 24
"""The length to offer when the user has not chosen one."""

LOWERCASE = "abcdefghijklmnopqrstuvwxyz"
UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
DIGITS = "0123456789"
SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{|}~"

_MAX_ATTEMPTS = 256
"""Whole-password draws before giving up. The worst case, eight characters from
all four classes, lacks a class with probability about 0.52, so all 256 draws
fail with probability below 10^-70."""
_BATCH_BYTES = 64


class PasswordErrorKind(enum.Enum):
    INVALID_LENGTH = "invalid password length"
    NO_CLASSES = "no character class is selected"
    ATTEMPTS_EXHAUSTED = "password generation failed"


class PasswordError(KindError[PasswordErrorKind]):
    """A password could not be generated."""


@dataclass(frozen=True, slots=True)
class PasswordClasses:
    """The character classes to draw from."""

    lowercase: bool = True
    uppercase: bool = True
    digits: bool = True
    symbols: bool = True

    def selected(self) -> list[str]:
        choices = (
            (self.lowercase, LOWERCASE),
            (self.uppercase, UPPERCASE),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        )
        return [characters for chosen, characters in choices if chosen]


def accept_limit(size: int) -> int:
    """The bound below which ``byte % size`` is uniform."""
    return 256 - 256 % size


def generate_password(
    length: int, classes: PasswordClasses, source: Callable[[int], bytes] = random_bytes
) -> str:
    """Generate a password with at least one character of every selected class.

    ``source`` returns independent uniform bytes. Raises :class:`PasswordError`
    or, for a failed random source, ``CryptoError``.
    """
    if not MIN_GENERATED_LENGTH <= length <= MAX_GENERATED_LENGTH:
        raise PasswordError(PasswordErrorKind.INVALID_LENGTH)
    sets = classes.selected()
    if not sets:
        raise PasswordError(PasswordErrorKind.NO_CLASSES)
    alphabet = "".join(sets)
    limit = accept_limit(len(alphabet))
    pending = iter(b"")
    for _ in range(_MAX_ATTEMPTS):
        password: list[str] = []
        while len(password) < length:
            byte = next(pending, None)
            if byte is None:
                pending = iter(source(_BATCH_BYTES))
            elif byte < limit:
                password.append(alphabet[byte % len(alphabet)])
        if all(any(char in characters for char in password) for characters in sets):
            return "".join(password)
    raise PasswordError(PasswordErrorKind.ATTEMPTS_EXHAUSTED)
