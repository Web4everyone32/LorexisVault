"""The commands the interface may call. ``contract.ts`` holds the other side.

Every command runs on a thread of its own, so the window and ``session_lock``
keep working while another one waits. An argument reaches a command only after
it has been checked against the type that the command declares.
"""

import json
import typing
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from lorexisvault import __version__
from lorexisvault.application import (
    AppError,
    EntryDetail,
    EntryDraft,
    EntryList,
    ErrorCode,
    FieldRef,
    GeneratorOptions,
    ListQuery,
    Overview,
    PackageInfo,
    SecretText,
    SessionView,
    Settings,
    VaultRef,
)
from lorexisvault.application.wire import WireError, decode, encode, parse_json

from .clipboard import Cleared
from .files import Dialogs, FileKind, destination
from .shell import Copied, Shell


@dataclass(frozen=True, slots=True)
class AppInfo:
    """Public facts about this build."""

    version: str
    experimental: bool


@dataclass(frozen=True, slots=True)
class _Command:
    run: Callable[..., object]
    arguments: dict[str, Any]


COMMANDS: dict[str, _Command] = {}
"""The allowlist: only what :func:`_command` marks can be called."""


def _command[F: Callable[..., object]](run: F) -> F:
    arguments = typing.get_type_hints(run)
    arguments.pop("return")
    COMMANDS[run.__name__] = _Command(run, arguments)
    return run


class Commands:
    def __init__(self, shell: Shell, dialogs: Dialogs, protect: Callable[[Settings], None]) -> None:
        self._shell = shell
        self._service = shell.service
        self._dialogs = dialogs
        self._protect = protect

    def call(self, name: str, arguments: str) -> tuple[bool, str]:
        """Run a command with a JSON object of arguments.

        Returns whether it succeeded, and its result or error as JSON.
        """
        try:
            return True, json.dumps(encode(self._run(name, arguments)))
        except AppError as error:
            failure = {"code": error.kind.value}
            if error.field is not None:
                failure["field"] = error.field
            return False, json.dumps(failure)
        except Exception:
            return False, json.dumps({"code": ErrorCode.INTERNAL.value})

    def _run(self, name: str, arguments: str) -> object:
        command = COMMANDS.get(name)
        given = parse_json(arguments)
        if command is None or not isinstance(given, dict):
            raise WireError
        if given.keys() != command.arguments.keys():
            raise WireError
        checked = {key: decode(kind, given[key]) for key, kind in command.arguments.items()}
        return command.run(self, **checked)

    @_command
    def app_info(self) -> AppInfo:
        return AppInfo(__version__, experimental=True)

    # Session.

    @_command
    def session_get(self) -> SessionView:
        return self._service.session()

    @_command
    def vault_choose_new(self) -> VaultRef | None:
        with self._shell.dialog():
            path = self._dialogs.save(FileKind.VAULT, "Create a vault", "Vault")
            if path is None:
                return None
            return self._shell.choose_new_vault(destination(path, FileKind.VAULT))

    @_command
    def vault_create(self, passphrase: SecretText) -> SessionView:
        return self._shell.create_vault(passphrase)

    @_command
    def vault_open(self) -> SessionView | None:
        with self._shell.dialog():
            path = self._dialogs.open(FileKind.VAULT, "Open a vault")
            return None if path is None else self._shell.select_vault(path)

    @_command
    def vault_close(self) -> SessionView:
        return self._shell.close_vault()

    @_command
    def session_unlock(self, passphrase: SecretText) -> SessionView:
        return self._shell.unlock(passphrase)

    @_command
    def session_lock(self) -> None:
        self._shell.lock()

    @_command
    def session_touch(self) -> None:
        self._service.touch()

    # Entries.

    @_command
    def entry_list(self, query: ListQuery) -> EntryList:
        return self._service.list(query)

    @_command
    def vault_overview(self) -> Overview:
        return self._service.overview()

    @_command
    def entry_get(self, id: str) -> EntryDetail:
        return self._service.entry(id)

    @_command
    def entry_reveal(self, id: str, field: FieldRef) -> SecretText:
        return self._service.reveal(id, field)

    @_command
    def entry_copy(self, id: str, field: FieldRef) -> Copied:
        return self._shell.copy_field(id, field)

    @_command
    def entry_save(self, draft: EntryDraft) -> EntryDetail:
        return self._service.save(draft)

    @_command
    def entry_set_favorite(self, id: str, favorite: bool) -> EntryDetail:
        return self._service.set_favorite(id, favorite)

    @_command
    def entry_trash(self, id: str) -> None:
        self._service.trash(id)

    @_command
    def entry_untrash(self, id: str) -> EntryDetail:
        return self._service.untrash(id)

    @_command
    def entry_purge(self, id: str) -> None:
        self._service.purge(id)

    @_command
    def entry_clear_history(self, id: str) -> EntryDetail:
        return self._service.clear_history(id)

    @_command
    def trash_empty(self) -> int:
        return self._service.empty_trash()

    # Generator and clipboard.

    @_command
    def password_generate(self, options: GeneratorOptions) -> SecretText:
        return self._service.generate(options)

    @_command
    def password_copy(self, value: SecretText) -> Copied:
        return self._shell.copy_value(value)

    @_command
    def clipboard_clear(self) -> Cleared:
        return self._shell.clear_clipboard()

    # Keys, backup, and recovery.

    @_command
    def vault_change_passphrase(self, current: SecretText, next: SecretText) -> None:
        self._service.change_passphrase(current, next)

    @_command
    def vault_rotate_key(self, passphrase: SecretText) -> None:
        self._service.rotate_key(passphrase)

    def _vault_name(self) -> str:
        """The name to suggest for a copy of the open vault."""
        vault = self._service.session().vault
        return vault.name if vault else "Vault"

    @_command
    def vault_back_up(self, passphrase: SecretText) -> PackageInfo | None:
        self._shell.require_unlocked()
        with self._shell.dialog():
            name = f"{self._vault_name()} backup"
            path = self._dialogs.save(FileKind.VAULT, "Back up the vault", name)
            if path is None:
                return None
            return self._service.back_up(destination(path, FileKind.VAULT), passphrase)

    @_command
    def recovery_export(self, passphrase: SecretText, recovery: SecretText) -> PackageInfo | None:
        self._shell.require_unlocked()
        with self._shell.dialog():
            title = "Export a recovery package"
            path = self._dialogs.save(FileKind.RECOVERY, title, self._vault_name())
            if path is None:
                return None
            path = destination(path, FileKind.RECOVERY)
            return self._service.export_recovery(path, passphrase, recovery)

    @_command
    def recovery_choose(self) -> VaultRef | None:
        with self._shell.dialog():
            path = self._dialogs.open(FileKind.RECOVERY, "Choose a recovery package")
            return None if path is None else self._shell.choose_package(path)

    @_command
    def recovery_verify(self, recovery: SecretText, passphrase: SecretText) -> PackageInfo:
        return self._service.verify_recovery(self._shell.package, recovery, passphrase)

    @_command
    def recovery_restore(self, recovery: SecretText, passphrase: SecretText) -> PackageInfo | None:
        package = self._shell.package
        with self._shell.dialog():
            title = "Restore to a new vault"
            path = self._dialogs.save(FileKind.VAULT, title, "Restored vault")
            if path is None:
                return None
            path = destination(path, FileKind.VAULT)
            return self._shell.restore(package, recovery, passphrase, path)

    # Settings.

    @_command
    def settings_get(self) -> Settings:
        return self._shell.settings

    @_command
    def settings_set(self, settings: Settings) -> Settings:
        return self._shell.set_settings(settings, self._protect)
