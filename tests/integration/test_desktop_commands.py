"""The commands as the page calls them, and the files they may write."""

import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from lorexisvault import __version__
from lorexisvault.application import ErrorCode, LockReason, Settings
from lorexisvault.desktop.clipboard import Cleared
from lorexisvault.desktop.commands import COMMANDS, Commands
from lorexisvault.desktop.files import FileKind, destination

from .app import PASSPHRASE, RECOVERY, refused
from .test_desktop_shell import Bare

CONTRACT = (Path(__file__).parents[2] / "apps/desktop/src/lib/contract.ts").read_text("utf-8")


class Answers:
    """Stands in for the native dialogs."""

    def __init__(self) -> None:
        self.next: Path | None = None
        self.asked: list[tuple[str, ...]] = []

    def open(self, kind: FileKind, title: str) -> Path | None:
        self.asked.append((kind.name, title))
        return self.next

    def save(self, kind: FileKind, title: str, name: str) -> Path | None:
        self.asked.append((kind.name, title, name))
        return self.next


class Page(Bare):
    def __init__(self, directory: Path) -> None:
        super().__init__(directory)
        self.answers = Answers()
        self.protected: list[bool] = []
        self.commands = Commands(
            self.shell, self.answers, lambda new: self.protected.append(new.hide_from_capture)
        )

    def call(self, command: str, **arguments: Any) -> Any:
        """The result of a command that must succeed."""
        succeeded, value = self.commands.call(command, json.dumps(arguments))
        assert succeeded, value
        return json.loads(value)

    def refusal(self, command: str, **arguments: Any) -> Any:
        succeeded, value = self.commands.call(command, json.dumps(arguments))
        assert not succeeded, value
        return json.loads(value)

    def create(self, name: str = "main") -> None:
        self.answers.next = self.dir / name
        self.call("vault_choose_new")
        assert self.call("vault_create", passphrase=PASSPHRASE)["phase"] == "unlocked"


@pytest.fixture
def page(tmp_path: Path) -> Page:
    return Page(tmp_path)


SECRET = {"action": "set", "value": "synthetic"}
DRAFT = {
    "id": None,
    "revision": None,
    "kind": "login",
    "title": "synthetic",
    "username": "",
    "url": "",
    "category": None,
    "tags": ["a"],
    "favorite": False,
    "password": SECRET,
    "notes": {"action": "keep"},
    "customFields": [{"name": "pin", "hidden": True, "value": SECRET}],
}
SAMPLES: dict[str, dict[str, Any]] = {
    "app_info": {},
    "session_get": {},
    "vault_choose_new": {},
    "vault_create": {"passphrase": "synthetic"},
    "vault_open": {},
    "vault_close": {},
    "session_unlock": {"passphrase": "synthetic"},
    "session_lock": {},
    "session_touch": {},
    "entry_list": {"query": {"view": "all", "text": "", "category": None, "tag": None}},
    "vault_overview": {},
    "entry_get": {"id": "00"},
    "entry_reveal": {"id": "00", "field": {"kind": "custom", "name": "pin"}},
    "entry_copy": {"id": "00", "field": {"kind": "history", "index": 0, "revision": "00"}},
    "entry_save": {"draft": DRAFT},
    "entry_set_favorite": {"id": "00", "favorite": True},
    "entry_trash": {"id": "00"},
    "entry_untrash": {"id": "00"},
    "entry_purge": {"id": "00"},
    "entry_clear_history": {"id": "00"},
    "trash_empty": {},
    "password_generate": {
        "options": {
            "length": 24,
            "lowercase": True,
            "uppercase": True,
            "digits": True,
            "symbols": True,
        }
    },
    "password_copy": {"value": "synthetic"},
    "clipboard_clear": {},
    "vault_change_passphrase": {"current": "synthetic", "next": "synthetic"},
    "vault_rotate_key": {"passphrase": "synthetic"},
    "vault_back_up": {"passphrase": "synthetic"},
    "recovery_export": {"passphrase": "synthetic", "recovery": "synthetic"},
    "recovery_choose": {},
    "recovery_verify": {"recovery": "synthetic", "passphrase": "synthetic"},
    "recovery_restore": {"recovery": "synthetic", "passphrase": "synthetic"},
    "settings_get": {},
    "settings_set": {
        "settings": {
            "theme": "dark",
            "autoLockMinutes": 5,
            "clipboardSeconds": 30,
            "lockOnMinimize": False,
            "hideFromCapture": True,
            "generator": {
                "length": 24,
                "lowercase": True,
                "uppercase": True,
                "digits": True,
                "symbols": True,
            },
        }
    },
}


# ----- Agreement with the interface ----------------------------------------


def test_the_command_lists_agree() -> None:
    called = re.findall(r'invoke<.*>\(\s*"(\w+)"', CONTRACT)
    assert len(called) == len(set(called)) == 33
    assert set(called) == COMMANDS.keys() == SAMPLES.keys()


def test_the_events_and_error_codes_agree() -> None:
    for event in ("session-locked", "clipboard-clear"):
        assert f'("{event}"' in CONTRACT

    def union(name: str) -> set[str]:
        found = re.search(rf"export type {name} =([^;]*);", CONTRACT)
        assert found
        return set(re.findall(r'"(\w+)"', found[1]))

    assert union("ErrorCode") == {code.value for code in ErrorCode}
    assert union("LockReason") == {reason.value for reason in LockReason}
    assert union("ClipboardResult") == {cleared.value for cleared in Cleared}


@pytest.mark.parametrize("command", SAMPLES)
def test_every_command_accepts_the_arguments_of_the_contract(page: Page, command: str) -> None:
    # Arguments that do not fit would be an internal error.
    succeeded, value = page.commands.call(command, json.dumps(SAMPLES[command]))
    assert succeeded or json.loads(value)["code"] != "internal"


def test_commands_answer_in_the_shape_of_the_contract(page: Page) -> None:
    assert page.call("app_info") == {"version": __version__, "experimental": True}
    assert page.call("session_get") == {"phase": "noVault", "vault": None}
    assert page.call("password_copy", value="synthetic") == {"clearsInSeconds": 30}
    assert page.copied()
    assert page.call("session_lock") is None
    assert not page.copied()
    assert page.refusal("vault_create", passphrase="synthetic") == {"code": "nothingChosen"}
    page.create()
    untitled = {**DRAFT, "title": " "}
    assert page.refusal("entry_save", draft=untitled) == {"code": "invalidInput", "field": "title"}


# ----- What is refused -----------------------------------------------------


@pytest.mark.parametrize(
    ("command", "arguments"),
    [
        ("no_such_command", "{}"),
        ("_run", "{}"),
        ("call", "{}"),
        ("__init__", "{}"),
        ("session_get", ""),
        ("session_get", "[]"),
        ("session_get", "null"),
        ("session_get", '{"extra": 1}'),
        ("entry_get", "{}"),
        ("entry_get", '{"id": 1}'),
        ("entry_get", '{"id": null}'),
        ("entry_get", '{"id": "00", "id": "01"}'),
        ("entry_get", '{"id": "\\ud800"}'),
        ("entry_set_favorite", '{"id": "00", "favorite": 1}'),
        ("password_copy", '{"value": {"path": "secret"}}'),
        ("entry_reveal", '{"id": "00", "field": {"kind": "other"}}'),
        ("settings_set", '{"settings": {"theme": "dark", "unknown": true}}'),
    ],
)
def test_anything_else_is_refused_without_repeating_it(
    page: Page, command: str, arguments: str
) -> None:
    assert page.commands.call(command, arguments) == (False, '{"code": "internal"}')


def test_a_defect_does_not_show_what_caused_it(page: Page, monkeypatch: pytest.MonkeyPatch) -> None:
    def defect(*_: object) -> None:
        raise ValueError("synthetic secret")

    monkeypatch.setattr(page.shell.service, "overview", defect)
    assert page.refusal("vault_overview") == {"code": "internal"}


# ----- Files and dialogs ---------------------------------------------------


def test_a_cancelled_dialog_answers_with_nothing(page: Page) -> None:
    for command in ("vault_choose_new", "vault_open", "recovery_choose"):
        assert page.call(command) is None
    page.create()
    page.answers.next = None
    page.shell.choose_package(page.dir / "a.lvrecovery")
    for command in ("vault_back_up", "recovery_export", "recovery_restore"):
        assert page.call(command, **SAMPLES[command]) is None


def test_dialogs_are_not_shown_in_vain(page: Page) -> None:
    for command in ("vault_back_up", "recovery_export"):
        assert page.refusal(command, **SAMPLES[command]) == {"code": "locked"}
    for command in ("recovery_verify", "recovery_restore"):
        assert page.refusal(command, **SAMPLES[command]) == {"code": "nothingChosen"}
    assert page.answers.asked == []
    with page.shell.dialog():
        assert page.refusal("vault_open") == {"code": "dialogOpen"}


def test_a_vault_goes_through_backup_and_recovery(page: Page) -> None:
    page.create("Personal")
    page.call("entry_save", draft=DRAFT)
    page.answers.next = page.dir / "copy"
    backup = page.call("vault_back_up", passphrase=PASSPHRASE)
    assert backup == {"file": {"name": "copy", "location": str(page.dir)}, "records": 1}
    assert (page.dir / "copy.lvault").exists()
    exported = page.call("recovery_export", passphrase=PASSPHRASE, recovery=RECOVERY)
    assert exported["records"] == 1
    page.answers.next = page.dir / "copy.lvrecovery"
    assert page.call("recovery_choose")["name"] == "copy"
    secrets = {"recovery": RECOVERY, "passphrase": PASSPHRASE}
    assert page.call("recovery_verify", **secrets) == exported
    page.answers.next = page.dir / "restored"
    assert page.call("recovery_restore", **secrets)["file"]["name"] == "restored"
    session = page.call("session_get")
    assert session == {
        "phase": "locked",
        "vault": {"name": "restored", "location": str(page.dir)},
    }
    assert page.notices == [LockReason.USER]
    assert page.answers.asked == [
        ("VAULT", "Create a vault", "Vault"),
        ("VAULT", "Back up the vault", "Personal backup"),
        ("RECOVERY", "Export a recovery package", "Personal"),
        ("RECOVERY", "Choose a recovery package"),
        ("VAULT", "Restore to a new vault", "Restored vault"),
    ]


def test_settings_take_effect_when_stored(page: Page) -> None:
    settings = page.call("settings_get")
    assert settings["hideFromCapture"] is True
    settings["hideFromCapture"] = False
    assert page.call("settings_set", settings=settings) == settings
    assert page.protected == [False]
    settings["autoLockMinutes"] = 0
    assert page.refusal("settings_set", settings=settings)["code"] == "invalidInput"
    assert page.protected == [False]
    assert page.shell.settings == Settings(hide_from_capture=False)


@pytest.mark.parametrize(
    ("typed", "kind", "expected"),
    [
        ("Personal", FileKind.VAULT, "Personal.lvault"),
        ("Personal.", FileKind.VAULT, "Personal.lvault"),
        ("Personal.lvault", FileKind.VAULT, "Personal.lvault"),
        ("copy.bak", FileKind.VAULT, "copy.bak"),
        (".hidden", FileKind.VAULT, ".hidden.lvault"),
        ("Personal", FileKind.RECOVERY, "Personal.lvrecovery"),
    ],
)
def test_adds_a_missing_extension_only(
    tmp_path: Path, typed: str, kind: FileKind, expected: str
) -> None:
    assert destination(tmp_path / typed, kind) == tmp_path / expected


def test_refuses_a_file_that_exists(tmp_path: Path) -> None:
    (tmp_path / "Personal.lvault").touch()
    # The dialog saw no such file under the name the user typed.
    for typed in ("Personal", "Personal.lvault"):
        with refused(ErrorCode.ALREADY_EXISTS):
            destination(tmp_path / typed, FileKind.VAULT)


@pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege on Windows")
def test_refuses_a_link_whose_target_is_missing(tmp_path: Path) -> None:
    (tmp_path / "Personal.lvault").symlink_to(tmp_path / "missing")
    with refused(ErrorCode.ALREADY_EXISTS):
        destination(tmp_path / "Personal", FileKind.VAULT)
