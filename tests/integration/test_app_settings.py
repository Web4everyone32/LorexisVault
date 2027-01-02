"""Preferences and their file."""

import json
import sys
from dataclasses import replace

import pytest

from lorexisvault.application import (
    ErrorCode,
    GeneratorOptions,
    SessionPhase,
    Settings,
    Theme,
)
from lorexisvault.application.wire import encode

from .app import App, app, empty, invalid, refused

__all__ = ["app", "empty"]

CHANGED = Settings(
    theme=Theme.DARK,
    auto_lock_minutes=120,
    clipboard_seconds=10,
    lock_on_minimize=True,
    hide_from_capture=False,
    generator=GeneratorOptions(length=128, symbols=False),
)


def test_settings_survive_a_restart(empty: App) -> None:
    assert empty.service.settings() == Settings()
    for settings in (Settings(), CHANGED):
        assert empty.service.set_settings(settings) == settings
        assert empty.service.settings() == settings
    empty.restart()
    assert empty.service.settings() == CHANGED
    # Only the settings file remains.
    assert [item.name for item in empty.path("config").iterdir()] == ["settings.json"]


def test_the_file_is_the_one_that_earlier_versions_wrote(empty: App) -> None:
    empty.service.set_settings(Settings())
    assert empty.path("config/settings.json").read_bytes().decode() == (
        '{\n  "theme": "system",\n  "autoLockMinutes": 5,\n  "clipboardSeconds": 30,\n'
        '  "lockOnMinimize": false,\n  "hideFromCapture": true,\n  "generator": {\n'
        '    "length": 24,\n    "lowercase": true,\n    "uppercase": true,\n'
        '    "digits": true,\n    "symbols": true\n  }\n}'
    )


@pytest.mark.parametrize(
    ("field", "settings"),
    [
        ("autoLockMinutes", Settings(auto_lock_minutes=0)),
        ("autoLockMinutes", Settings(auto_lock_minutes=121)),
        ("clipboardSeconds", Settings(clipboard_seconds=9)),
        ("clipboardSeconds", Settings(clipboard_seconds=301)),
        ("generator", Settings(generator=GeneratorOptions(length=7))),
        ("generator", Settings(generator=GeneratorOptions(24, False, False, False, False))),
    ],
)
def test_out_of_range_settings_are_refused_and_not_applied(
    empty: App, field: str, settings: Settings
) -> None:
    with invalid(field):
        empty.service.set_settings(settings)
    assert empty.service.settings() == Settings()
    assert not empty.path("config/settings.json").exists()


def test_unusable_files_fall_back_to_the_defaults(app: App) -> None:
    stored = app.path("config/settings.json")
    for contents in (
        b"",
        b"{",
        b"[]",
        b"\0\1",
        b"\xff",
        b"[" * 60_000,
        b'{"theme":"dark","unknown":1}',
        b'{"theme":"purple"}',
        b'{"theme":"dark","theme":"dark"}',
        b'{"theme":"dark","autoLockMinutes":true}',
        b'{"theme":"dark","autoLockMinutes":5.0}',
        json.dumps(encode(CHANGED)).replace("120", "65535").encode(),
    ):
        stored.write_bytes(contents)
        app.restart()
        assert app.service.settings() == Settings(), contents
        # The other file is unaffected.
        assert app.service.session().phase is SessionPhase.LOCKED
    # Missing settings take their defaults.
    stored.write_text('{"theme":"dark"}', "utf-8")
    app.path("config/last-vault.json").write_text("{", "utf-8")
    app.restart()
    assert app.service.settings() == replace(Settings(), theme=Theme.DARK)
    assert app.service.session().phase is SessionPhase.NO_VAULT


@pytest.mark.parametrize(
    "contents", ["[]", "{}", '{"path":1}', '{"path":"relative"}', '{"path":"\\ud800"}']
)
def test_an_unusable_last_vault_is_ignored(app: App, contents: str) -> None:
    app.path("config/last-vault.json").write_text(contents, "utf-8")
    app.restart()
    assert app.service.session().phase is SessionPhase.NO_VAULT


def test_an_unwritable_directory_stops_settings_but_not_vaults(empty: App) -> None:
    # A file where the directory should be.
    empty.path("config").write_bytes(b"x")
    with refused(ErrorCode.IO):
        empty.service.set_settings(CHANGED)
    assert empty.service.settings() == Settings()
    assert empty.create("main.lvault").phase is SessionPhase.UNLOCKED


@pytest.mark.skipif(sys.platform == "win32", reason="Unix permissions")
def test_configuration_files_are_private(app: App) -> None:
    app.service.set_settings(CHANGED)
    config = app.path("config")
    assert config.stat().st_mode & 0o777 == 0o700
    for name in ("settings.json", "last-vault.json"):
        assert (config / name).stat().st_mode & 0o777 == 0o600
