"""Password and passphrase generation."""

import math
from collections import Counter
from collections.abc import Callable, Iterable

import pytest

from lorexisvault.crypto import CryptoError, CryptoErrorKind
from lorexisvault.generator import (
    DEFAULT_GENERATED_LENGTH,
    MAX_GENERATED_LENGTH,
    MIN_GENERATED_LENGTH,
    PasswordClasses,
    generate_passphrase,
    generate_password,
    passphrase_entropy_bits,
)
from lorexisvault.generator.passphrase import (
    MAX_PASSPHRASE_WORDS,
    PassphraseErrorKind,
    check_wordlist,
)
from lorexisvault.generator.password import (
    DIGITS,
    LOWERCASE,
    SYMBOLS,
    UPPERCASE,
    PasswordErrorKind,
    accept_limit,
)
from tests.helpers import fails

ALL = PasswordClasses()
WORDS = ("amber", "birch", "cedar", "delta")
RANDOMNESS = CryptoErrorKind.RANDOMNESS_UNAVAILABLE


def replay(values: Iterable[bytes]) -> Callable[[int], bytes]:
    """A random source that replays fixed values and then fails."""
    pending = iter(values)

    def source(count: int) -> bytes:
        value = next(pending, None)
        if value is None:
            raise CryptoError(RANDOMNESS)
        assert len(value) == count
        return value

    return source


def draws(*values: int) -> Callable[[int], bytes]:
    return replay(value.to_bytes(4) for value in values)


def test_accept_limit_is_a_multiple_of_the_alphabet() -> None:
    for size in range(1, 257):
        assert accept_limit(size) % size == 0
        assert 256 - accept_limit(size) < size
    assert accept_limit(90) == 180


def test_bytes_at_or_above_the_limit_are_rejected() -> None:
    # Digits only: n = 10, limit = 250. Bytes 250 to 255 must be skipped.
    digits = PasswordClasses(lowercase=False, uppercase=False, symbols=False)
    source = replay([bytes([255, 254]) * 32, bytes(range(64))])
    assert generate_password(8, digits, source) == "01234567"


@pytest.mark.parametrize(
    "length", [MIN_GENERATED_LENGTH, DEFAULT_GENERATED_LENGTH, MAX_GENERATED_LENGTH]
)
def test_passwords_have_the_requested_length_and_every_class(length: int) -> None:
    password = generate_password(length, ALL)
    assert len(password) == length
    for characters in (LOWERCASE, UPPERCASE, DIGITS, SYMBOLS):
        assert set(password) & set(characters)


def test_deselected_classes_are_absent() -> None:
    password = generate_password(64, PasswordClasses(symbols=False, uppercase=False))
    assert set(password) <= set(LOWERCASE + DIGITS)


def test_invalid_password_requests_are_rejected() -> None:
    for length in (0, MIN_GENERATED_LENGTH - 1, MAX_GENERATED_LENGTH + 1):
        with fails(PasswordErrorKind.INVALID_LENGTH):
            generate_password(length, ALL)
    with fails(PasswordErrorKind.NO_CLASSES):
        generate_password(16, PasswordClasses(False, False, False, False))


def test_password_randomness_failure_is_reported() -> None:
    with fails(RANDOMNESS):
        generate_password(16, ALL, replay([]))
    with fails(PasswordErrorKind.ATTEMPTS_EXHAUSTED):
        generate_password(16, ALL, bytes)


def test_words_are_chosen_by_index_and_joined() -> None:
    assert generate_passphrase(WORDS, 3, "-", draws(0, 5, 2)) == "amber-birch-cedar"
    assert generate_passphrase(WORDS, 1, " ", draws(3)) == "delta"


def test_draws_above_the_uniform_zone_are_rejected() -> None:
    # 2^32 is not a multiple of 3, so the top value is outside the zone.
    words, top = ("one", "two", "three"), (1 << 32) - 1
    assert generate_passphrase(words, 1, "-", draws(top, 4)) == "two"
    assert generate_passphrase(words, 1, "-", draws(top - 1)) == words[(top - 1) % 3]
    # A power-of-two list accepts every draw.
    assert generate_passphrase(WORDS, 1, "-", draws(top)) == "delta"


def test_a_failing_or_stuck_source_is_reported() -> None:
    with fails(RANDOMNESS):
        generate_passphrase(WORDS, 2, "-", draws(1))
    with fails(RANDOMNESS):
        generate_passphrase(("one", "two", "three"), 1, "-", lambda count: b"\xff" * count)


def test_invalid_passphrase_parameters_are_rejected() -> None:
    for words in (0, MAX_PASSPHRASE_WORDS + 1):
        with fails(PassphraseErrorKind.INVALID_WORD_COUNT):
            generate_passphrase(WORDS, words, "-")
    for separator in ("", "\n"):
        with fails(PassphraseErrorKind.INVALID_SEPARATOR):
            generate_passphrase(WORDS, 2, separator)
    for wordlist in (["only"], ["a", "a"], ["a", ""], ["a", "b\tc"], ["a-b", "c"]):
        with fails(PassphraseErrorKind.INVALID_WORDLIST):
            generate_passphrase(wordlist, 2, "-")


def test_words_sharing_separator_characters_are_rejected() -> None:
    # "a-" + "--" + "b" and "a" + "--" + "-b" would both give "a---b".
    with fails(PassphraseErrorKind.INVALID_WORDLIST):
        check_wordlist(["a", "a-", "b", "-b"], "--")
    check_wordlist(["a", "b", "c", "d"], "--")


def test_entropy_is_words_times_log2_of_the_list() -> None:
    assert passphrase_entropy_bits(4, 3) == pytest.approx(6.0)
    assert passphrase_entropy_bits(7776, 6) == pytest.approx(6 * math.log2(7776))
    assert passphrase_entropy_bits(7776, 6) == pytest.approx(77.548_875)
    assert passphrase_entropy_bits(0, 6) == passphrase_entropy_bits(1, 6) == 0


def test_the_os_source_produces_valid_and_roughly_uniform_phrases() -> None:
    counts: Counter[str] = Counter()
    for _ in range(400):
        words = generate_passphrase(WORDS, 5, " ").split(" ")
        assert len(words) == 5
        counts.update(words)
    # 2000 draws, 500 expected per word; the bound is about 8 standard
    # deviations, so a correct generator essentially never fails.
    assert set(counts) == set(WORDS)
    assert all(340 <= count <= 660 for count in counts.values())
