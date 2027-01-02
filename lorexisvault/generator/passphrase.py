"""Word-based passphrase generation.

The wordlist is a parameter: the project does not yet ship a production list.
Words are drawn uniformly and independently with rejection sampling over
32-bit values, so the entropy is exactly ``words * log2(len(wordlist))`` bits.
That holds because the words are distinct and none contains any character of
the separator, so every passphrase comes from exactly one sequence of draws.
"""

import enum
import math
from collections.abc import Callable, Sequence

from lorexisvault.crypto import CryptoError, CryptoErrorKind, random_bytes
from lorexisvault.utilities.errors import KindError
from lorexisvault.utilities.text import is_control

MIN_PASSPHRASE_WORDS = 1
MAX_PASSPHRASE_WORDS = 64
MIN_WORDLIST_LEN = 2

_MAX_DRAWS_PER_WORD = 1000
"""Draws allowed per word before the source is treated as broken. A working
source exceeds this with probability below 2^-1000."""
_SPACE = 1 << 32


class PassphraseErrorKind(enum.Enum):
    INVALID_WORD_COUNT = "invalid passphrase word count"
    INVALID_WORDLIST = "invalid passphrase wordlist"
    INVALID_SEPARATOR = "invalid passphrase separator"


class PassphraseError(KindError[PassphraseErrorKind]):
    """A passphrase could not be generated. Words are never included."""


def passphrase_entropy_bits(wordlist_len: int, words: int) -> float:
    """Bits of entropy of ``words`` words drawn from distinct words."""
    return words * math.log2(wordlist_len) if wordlist_len else 0.0


def generate_passphrase(
    wordlist: Sequence[str],
    words: int,
    separator: str,
    source: Callable[[int], bytes] = random_bytes,
) -> str:
    """Generate a passphrase of ``words`` words joined by ``separator``.

    ``source`` returns independent uniform bytes. Raises
    :class:`PassphraseError` or, for a failed random source, ``CryptoError``.
    """
    if not MIN_PASSPHRASE_WORDS <= words <= MAX_PASSPHRASE_WORDS:
        raise PassphraseError(PassphraseErrorKind.INVALID_WORD_COUNT)
    if not separator or any(map(is_control, separator)):
        raise PassphraseError(PassphraseErrorKind.INVALID_SEPARATOR)
    check_wordlist(wordlist, separator)
    return separator.join(wordlist[_draw(source, len(wordlist))] for _ in range(words))


def _draw(source: Callable[[int], bytes], count: int) -> int:
    # Accept draws below the largest multiple of ``count`` in 32 bits.
    zone = _SPACE - _SPACE % count
    for _ in range(_MAX_DRAWS_PER_WORD):
        value = int.from_bytes(source(4))
        if value < zone:
            return value % count
    raise CryptoError(CryptoErrorKind.RANDOMNESS_UNAVAILABLE)


def check_wordlist(wordlist: Sequence[str], separator: str) -> None:
    """Require distinct words that cannot be confused once joined."""
    if (
        not MIN_WORDLIST_LEN <= len(wordlist) < _SPACE
        or len(set(wordlist)) != len(wordlist)
        or any(
            not word or any(is_control(char) or char in separator for char in word)
            for word in wordlist
        )
    ):
        raise PassphraseError(PassphraseErrorKind.INVALID_WORDLIST)
