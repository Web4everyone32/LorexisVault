"""The configuration file of the command line: a few non-secret defaults.

It holds ``key = value`` lines, ``#`` comments, and blank lines. ``lvault
config set`` and ``unset`` rewrite it atomically. Concurrent writers do not
merge: the last rename wins. If the file is a symbolic link, the link is
replaced by a regular file and its target is left unchanged.

A malformed file is an error that names the file and the line number but never
the line's content, so a command never falls back silently to another vault.
``config path`` and ``config unset`` still work on a malformed file.
"""

import os
import re
import time
from dataclasses import dataclass
from pathlib import Path

from lorexisvault.generator import MAX_GENERATED_LENGTH, MIN_GENERATED_LENGTH
from lorexisvault.storage import has_reserved_suffix
from lorexisvault.utilities.errors import io_kind
from lorexisvault.utilities.files import replace_file
from lorexisvault.utilities.text import WHITESPACE, decode_utf8, encode_utf8, is_control

from .errors import CliError, not_found, rejected, runtime, usage
from .locations import config_path
from .text import is_invisible_format, path_text

_MAX_FILE_BYTES = 64 * 1024
_MAX_PATH_BYTES = 4096
_HEADER = "# LorexisVault CLI configuration. Managed by `lvault config`; holds no secrets.\n"

KEYS = {
    "vault": "default vault path when --vault and LVAULT_VAULT are absent (absolute path)",
    "generate.length": "default generated password length (8-128)",
}
"""Every supported key, in display order, with a short description."""


@dataclass(frozen=True, slots=True)
class Config:
    """Parsed and validated settings."""

    vault: Path | None = None
    generate_length: int | None = None

    def get(self, key: str) -> str | None:
        """The stored text of a key, if set."""
        value = self.vault if key == "vault" else self.generate_length
        return None if value is None else str(value)


class ConfigError(Exception):
    """An invalid value, or an invalid line of the file, without its text."""

    def __init__(self, reason: str, line: int = 0) -> None:
        super().__init__(reason)
        self.reason = reason
        self.line = line

    def at(self, path: Path) -> CliError:
        return runtime(
            f"the configuration file {path_text(path)} is invalid at line {self.line}: "
            f"{self.reason}; fix it or run lvault config unset"
        )


def generated_length(text: str) -> int | None:
    """A generated password length, if ``text`` is one in the valid range."""
    digits = re.fullmatch(r"\+?0*([0-9]{1,3})", text)
    length = int(digits[1]) if digits else 0
    return length if MIN_GENERATED_LENGTH <= length <= MAX_GENERATED_LENGTH else None


def _lines(text: str) -> list[str]:
    lines = text.split("\n")
    if not lines[-1]:
        lines.pop()
    return [line.removesuffix("\r") for line in lines]


def _split(line: str) -> tuple[str, str] | None:
    """The key and value of a line, or ``None`` for a blank or comment line."""
    trimmed = line.strip(WHITESPACE)
    if not trimmed or trimmed.startswith("#"):
        return None
    key, equals, value = trimmed.partition("=")
    if not equals:
        raise ConfigError("expected key = value")
    return key.strip(WHITESPACE), value.strip(WHITESPACE)


def _sets(line: str, key: str) -> bool:
    try:
        pair = _split(line)
    except ConfigError:
        return False
    return pair is not None and pair[0] == key


def parse(text: str) -> Config:
    """Parse and validate the whole file. Unknown and repeated keys are errors."""
    values: dict[str, Path | int] = {}
    for number, line in enumerate(_lines(text), 1):
        try:
            pair = _split(line)
            if pair is None:
                continue
            key, value = pair
            if key not in KEYS:
                raise ConfigError("unknown key")
            if key in values:
                raise ConfigError("the key is set more than once")
            values[key] = validate(key, value)
        except ConfigError as error:
            raise ConfigError(error.reason, number) from None
    vault, length = values.get("vault"), values.get("generate.length")
    return Config(
        vault if isinstance(vault, Path) else None, length if isinstance(length, int) else None
    )


def validate(key: str, value: str) -> Path | int:
    """The typed value of a key, or :class:`ConfigError`."""
    if key == "generate.length":
        length = generated_length(value)
        if length is None:
            raise ConfigError("generate.length must be a whole number from 8 to 128")
        return length
    if not value:
        raise ConfigError("the vault path is empty")
    encoded = encode_utf8(value)
    if encoded is None or len(encoded) > _MAX_PATH_BYTES:
        raise ConfigError("the vault path is longer than 4096 bytes")
    if any(is_control(char) or is_invisible_format(char) for char in value):
        raise ConfigError("the vault path contains a control or invisible format character")
    path = Path(value)
    if not path.is_absolute():
        raise ConfigError("the vault path must be absolute")
    if has_reserved_suffix(path):
        raise ConfigError(
            "the vault path is reserved (it looks like a SQLite sidecar or a temporary file)"
        )
    return path


def load() -> Config:
    """Load the configuration file. A missing file is an empty configuration."""
    path = config_path()
    return _parse_file(path, _read(path) or "")


def _parse_file(path: Path, text: str) -> Config:
    try:
        return parse(text)
    except ConfigError as error:
        raise error.at(path) from None


def _read(path: Path) -> str | None:
    """Read the file text, or ``None`` if it does not exist."""
    try:
        with path.open("rb") as file:
            data = file.read(_MAX_FILE_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError as error:
        kind = io_kind(error).value
        raise runtime(f"could not read the configuration file {path_text(path)}: {kind}") from None
    if len(data) > _MAX_FILE_BYTES:
        raise runtime(f"the configuration file {path_text(path)} is larger than 64 KiB")
    text = decode_utf8(data)
    if text is None:
        raise runtime(f"the configuration file {path_text(path)} is not UTF-8")
    return text


def set_in(text: str, key: str, value: str) -> str:
    """Rewrite ``text`` with ``key`` set, keeping comments and other keys."""
    line = f"{key} = {value}"
    kept: list[str] = []
    for old in _lines(text):
        if not _sets(old, key):
            kept.append(old)
        elif line not in kept:
            kept.append(line)
    written = line in kept
    out = "".join(f"{item}\n" for item in kept) or _HEADER
    return out if written else f"{out}{line}\n"


def unset_in(text: str, key: str) -> tuple[str, bool]:
    """Rewrite ``text`` without any line that sets ``key``, and tell whether
    there was one. Works on files that do not otherwise validate."""
    lines = _lines(text)
    kept = [line for line in lines if not _sets(line, key)]
    return "".join(f"{line}\n" for line in kept), len(kept) != len(lines)


def _write(path: Path, text: str) -> None:
    def failed(what: str, error: OSError) -> CliError:
        kind = io_kind(error).value
        return runtime(f"could not {what} the configuration file {path_text(path)}: {kind}")

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise failed("create the directory of", error) from None
    prefix = f".{path.name}.tmp-{os.getpid()}-{time.time_ns() % 1_000_000_000}"
    try:
        replace_file(path, text.encode(), lambda attempt: f"{prefix}-{attempt}")
    except OSError as error:
        raise failed("write", error) from None


def _known_key(key: str) -> None:
    if key not in KEYS:
        raise usage("unknown configuration key; run lvault config keys")


def get(key: str) -> str:
    """The stored value of a key."""
    _known_key(key)
    value = load().get(key)
    if value is None:
        raise not_found(
            "the key is not set in the configuration file; its built-in default applies"
        )
    return value


def store(key: str, value: str) -> Path:
    """Validate and store one value, and return the file's path."""
    _known_key(key)
    if value.strip(WHITESPACE) != value:
        # The file trims values, so storing one would change it silently.
        raise rejected("invalid value: it must not start or end with whitespace")
    try:
        validate(key, value)
    except ConfigError as error:
        raise rejected(f"invalid value: {error.reason}") from None
    path = config_path()
    text = _read(path) or ""
    _parse_file(path, text)
    following = set_in(text, key, value)
    _parse_file(path, following)
    _write(path, following)
    return path


def unset(key: str) -> tuple[Path, bool]:
    """Remove one value, and tell whether it was set."""
    _known_key(key)
    path = config_path()
    text = _read(path)
    if text is None:
        return path, False
    following, removed = unset_in(text, key)
    if removed:
        _write(path, following)
    return path, removed
