"""Preferences and the last vault's location, as two small JSON files.

They are two files so that damage to one does not lose the other. Neither
holds a secret.
"""

import itertools
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from lorexisvault.generator import MAX_GENERATED_LENGTH, MIN_GENERATED_LENGTH
from lorexisvault.utilities.files import replace_file
from lorexisvault.utilities.text import decode_utf8, encode_utf8

from .errors import AppError, ErrorCode, invalid
from .model import Settings
from .wire import WireError, decode, encode, parse_json

SETTINGS_FILE = "settings.json"
LAST_VAULT_FILE = "last-vault.json"
_MAX_BYTES = 64 * 1024
"""Far above any valid file, so a wrong file is not read into memory."""
_counter = itertools.count()


@dataclass(frozen=True, slots=True)
class ConfigDir:
    path: Path

    def load_settings(self) -> Settings:
        """The stored settings, or the defaults if they are missing, malformed,
        or out of range."""
        try:
            settings = decode(Settings, _read_json(self.path / SETTINGS_FILE))
            validate(settings)
        except (OSError, WireError, AppError):
            return Settings()
        return settings

    def store_settings(self, settings: Settings) -> None:
        self._store(SETTINGS_FILE, encode(settings))

    def load_last_vault(self) -> Path | None:
        """The last vault's path.

        The file is not looked for, because a network share that is out of
        reach would delay the start; unlocking reports a missing vault.
        """
        try:
            stored = _read_json(self.path / LAST_VAULT_FILE)
        except (OSError, WireError):
            return None
        text = stored.get("path") if isinstance(stored, dict) else None
        if not isinstance(text, str) or encode_utf8(text) is None or "\0" in text:
            return None
        path = Path(text)
        return path if path.is_absolute() else None

    def store_last_vault(self, path: Path) -> None:
        self._store(LAST_VAULT_FILE, {"path": str(path)})

    def _store(self, name: str, value: Any) -> None:
        data = encode_utf8(json.dumps(value, ensure_ascii=False, indent=2))
        if data is None:
            raise AppError(ErrorCode.INTERNAL)
        try:
            self.path.mkdir(mode=0o700, parents=True, exist_ok=True)
            replace_file(
                self.path / name, data, lambda _: f".{name}.{os.getpid()}-{next(_counter)}.tmp"
            )
        except OSError:
            raise AppError(ErrorCode.IO) from None


def validate(settings: Settings) -> None:
    """Check every range. The error names the setting."""
    if not 1 <= settings.auto_lock_minutes <= 120:
        raise invalid("autoLockMinutes")
    if not 10 <= settings.clipboard_seconds <= 300:
        raise invalid("clipboardSeconds")
    options = settings.generator
    if not MIN_GENERATED_LENGTH <= options.length <= MAX_GENERATED_LENGTH or not (
        options.lowercase or options.uppercase or options.digits or options.symbols
    ):
        raise invalid("generator")


def _read_json(path: Path) -> Any:
    with path.open("rb") as file:
        text = decode_utf8(file.read(_MAX_BYTES))
    if text is None:
        raise WireError
    return parse_json(text)
