"""Commands that act on a whole vault, its keys, and its copies."""

import os
import stat
import sys
from collections.abc import Callable
from pathlib import Path

from lorexisvault.core import KdfProfile, UnlockedVault, VaultError
from lorexisvault.generator import DEFAULT_GENERATED_LENGTH
from lorexisvault.recovery import export_vault, restore_vault, verify_package
from lorexisvault.storage import StorageError, VaultStore
from lorexisvault.utilities.errors import io_kind
from lorexisvault.vault_format import FormatError
from lorexisvault.vault_format.v1 import FORMAT_VERSION

from . import completions as shell_completions
from . import config as configuration
from .context import Context, decode_entries, kdf_profile, refuse_existing
from .errors import CliError, from_library, not_found, runtime, usage
from .locations import config_path
from .parser import Parsed
from .text import display, path_text


def init(ctx: Context, parsed: Parsed) -> None:
    profile = kdf_profile(parsed)
    path, _ = ctx.vault_path()
    refuse_existing(path)
    ctx.prompter.ensure_available()
    passphrase = ctx.new_passphrase("vault passphrase")
    ctx.prompter.ensure_consumed()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        kind = io_kind(error).value
        raise runtime(f"could not create the vault directory: {kind}") from None
    staged = UnlockedVault.create(passphrase, profile)
    VaultStore.create(path, staged.snapshot).close()
    print(f"Created an empty vault at {path_text(path)}")


def unlock(ctx: Context, _: Parsed) -> None:
    unlocked = ctx.unlock()
    ctx.prompter.ensure_consumed()
    print(f"Unlocked the vault and verified {len(unlocked.entries())} entries.")
    print(
        "lvault keeps no session: each command asks for the passphrase, "
        "authenticates on its own, and wipes its keys on exit."
    )


def lock(_: Context, __: Parsed) -> None:
    print(
        "lvault holds no unlocked session, so there is nothing to lock. "
        "Each command authenticates on its own and wipes its keys on exit."
    )


def status(ctx: Context, _: Parsed) -> None:
    path, _source = ctx.vault_path()
    print(f"vault: {path_text(path)}")
    if not os.path.exists(path):  # noqa: PTH110 - never raises
        print("exists: no")
        raise not_found("no vault at the configured path")
    with VaultStore.open(path) as store:
        snapshot = store.load()
    print("exists: yes")
    print(f"format version: {FORMAT_VERSION}")
    print(
        f"key generation: {snapshot.header.active_generation} "
        "(from the public header; not authenticated)"
    )
    print(f"records: {len(snapshot.records)} (stored row count; not authenticated)")


def _path(parsed: Parsed, index: int, missing: str) -> Path:
    if index >= len(parsed.positionals):
        raise usage(missing)
    return Path(parsed.positionals[index])


def backup(ctx: Context, parsed: Parsed) -> None:
    destination = _path(parsed, 0, "backup needs a destination path")
    refuse_existing(destination)
    unlocked = ctx.unlock()
    ctx.prompter.ensure_consumed()
    unlocked.entries()
    # Both this command and the store refuse an existing destination, so a
    # success means this command created the file.
    unlocked.store.backup_to(destination)

    def verify() -> int:
        try:
            with VaultStore.open_untrusted_snapshot(destination) as store:
                copy = store.load()
        except StorageError:
            raise runtime("the backup was written but could not be read back") from None
        try:
            session = UnlockedVault.unlock(copy, unlocked.passphrase)
            session.verify_all(copy)
        except VaultError:
            raise runtime("the backup was written but failed verification") from None
        return len(decode_entries(session, copy))

    count = verify_new_backup(destination, verify)
    print(
        f"Wrote a backup to {path_text(destination)} and verified it by unlocking "
        f"({count} entries)."
    )


def verify_new_backup(destination: Path, verify: Callable[[], int]) -> int:
    """Run ``verify`` on a backup this command just created.

    If it fails, the copy is removed, so an unverified file is never left
    behind silently.
    """
    try:
        return verify()
    except CliError as error:
        try:
            destination.unlink()
            outcome = "the unverified copy was removed"
        except OSError as removal:
            outcome = (
                f"the unverified copy at {path_text(destination)} could not be removed "
                f"({io_kind(removal).value}); delete it"
            )
        raise CliError(error.code, f"{error.message}; {outcome}") from None


def export(ctx: Context, parsed: Parsed) -> None:
    package = _path(parsed, 0, "missing package path")
    refuse_existing(package)
    ctx.prompter.ensure_available()
    path = ctx.existing_vault()
    passphrase = ctx.passphrase()
    recovery = ctx.new_passphrase("recovery passphrase")
    ctx.prompter.ensure_consumed()
    summary = export_vault(path, passphrase, recovery, package)
    print(
        f"Wrote an encrypted recovery package to {path_text(package)} "
        f"({summary.records} records, generation {summary.generation}) "
        "and verified that it decrypts to the vault."
    )


def _existing_package(parsed: Parsed) -> Path:
    package = _path(parsed, 0, "missing package path")
    if not os.path.exists(package):  # noqa: PTH110 - never raises
        raise not_found("no recovery package at that path")
    return package


def _package_passphrases(ctx: Context) -> tuple[bytes | bytearray, bytes | bytearray]:
    ctx.prompter.ensure_available()
    recovery = ctx.prompter.secret("Recovery passphrase: ", "recovery passphrase")
    passphrase = ctx.passphrase()
    ctx.prompter.ensure_consumed()
    return recovery.encode(), passphrase


def verify_recovery(ctx: Context, parsed: Parsed) -> None:
    package = _existing_package(parsed)
    summary = verify_package(package, *_package_passphrases(ctx))
    print(
        "The recovery package decrypts, unlocks, and verifies "
        f"({summary.records} records, generation {summary.generation})."
    )


def restore(ctx: Context, parsed: Parsed) -> None:
    profile = kdf_profile(parsed)
    _path(parsed, 0, "missing package path")
    destination = _path(parsed, 1, "missing destination vault path")
    package = _existing_package(parsed)
    refuse_existing(destination)
    summary = restore_vault(package, *_package_passphrases(ctx), destination, profile)
    print(
        f"Restored {summary.records} records into a new vault at {path_text(destination)}. "
        "The restored vault has a new identity and keys and opens with the same vault passphrase."
    )


def change_password(ctx: Context, parsed: Parsed) -> None:
    profile = kdf_profile(parsed)
    unlocked = ctx.unlock()
    new = ctx.new_passphrase("vault passphrase")
    ctx.prompter.ensure_consumed()
    staged = unlocked.session.change_passphrase(
        unlocked.snapshot, unlocked.passphrase, new, profile
    )
    unlocked.commit(staged.snapshot)
    print("Changed the vault passphrase.")


def rotate_key(ctx: Context, _: Parsed) -> None:
    unlocked = ctx.unlock()
    ctx.prompter.ensure_consumed()
    staged = unlocked.session.rotate(unlocked.snapshot, unlocked.passphrase)
    unlocked.commit(staged.snapshot)
    print(f"Rotated the vault key to generation {staged.session.generation}.")


def config(ctx: Context, parsed: Parsed) -> None:
    action = parsed.positional(0, "config action") or "show"
    key = parsed.positional(1, "configuration key")
    value = parsed.positional(2, "configuration value")
    match action, key, value:
        case "show", None, None:
            _show_config(ctx)
        case "keys", None, None:
            for name, description in configuration.KEYS.items():
                print(f"{name:<16} {description}")
        case "path", None, None:
            print(path_text(config_path()))
        case "get", str(), None:
            print(display(configuration.get(key)))
        case "set", str(), str():
            print(f"Set {key} in {path_text(configuration.store(key, value))}")
        case "unset", str(), None:
            path, removed = configuration.unset(key)
            if removed:
                print(f"Removed {key} from {path_text(path)}")
            else:
                print(f"{key} was not set; nothing changed")
        case _:
            raise usage("config takes show, keys, path, get KEY, set KEY VALUE, or unset KEY")


def _show_config(ctx: Context) -> None:
    file = config_path()
    length = configuration.load().generate_length
    path, source = ctx.vault_path()
    profile = KdfProfile.V1_DEFAULT
    print(f"vault: {path_text(path)}")
    print(f"vault source: {source.value}")
    print(
        "secret input: standard input, one line per prompt (--passphrase-stdin)"
        if ctx.prompter.stdin_mode
        else "secret input: hidden terminal prompt"
    )
    print(
        f"new passphrase KDF: Argon2id, {profile.memory_kib} KiB, "
        f"{profile.passes} passes, {profile.lanes} lanes"
    )
    present = "present" if os.path.exists(file) else "not present"  # noqa: PTH110 - never raises
    print(f"configuration file: {path_text(file)} ({present})")
    if length is None:
        print(f"generate.length: {DEFAULT_GENERATED_LENGTH} (built-in default)")
    else:
        print(f"generate.length: {length} (configuration file)")


def completions(_: Context, parsed: Parsed) -> None:
    shell = parsed.positional(0, "shell name")
    if shell is None:
        raise usage("completions needs bash, zsh, fish, or powershell")
    script = shell_completions.script(shell)
    if script is None:
        raise usage("the shell must be bash, zsh, fish, or powershell")
    print(script, end="")


def doctor(ctx: Context, _: Parsed) -> None:
    path, _source = ctx.vault_path()
    print(f"vault: {path_text(path)}")
    try:
        found = path.lstat()
    except FileNotFoundError:
        print("error: no vault file at this path")
        raise not_found("no vault at the configured path") from None
    except OSError as error:
        kind = io_kind(error).value
        raise runtime(f"could not inspect the vault file: {kind}") from None
    problems = 0
    if stat.S_ISREG(found.st_mode):
        print(f"ok: vault file exists ({found.st_size} bytes)")
    else:
        print("error: the vault path is not a regular file")
        problems += 1
    journal = os.path.exists(f"{path}-journal")  # noqa: PTH110 - never raises
    if journal:
        print(
            "warning: a rollback journal from an interrupted write is present; "
            "the next command that opens the vault recovers it"
        )
    for suffix in ("-wal", "-shm"):
        if os.path.exists(f"{path}{suffix}"):  # noqa: PTH110 - never raises
            print(f"error: unexpected {suffix} sidecar; v1 vaults never use WAL mode")
            problems += 1
    if not journal and not problems:
        print("ok: no journal sidecars")
    _report_permissions(found)
    if journal or problems:
        print("skipped: schema verification (resolve the findings above first)")
    elif problem := _structure_problem(path):
        print(f"error: {problem}")
        problems += 1
    print("note: doctor does not authenticate the vault; run lvault unlock to verify every entry")
    if problems:
        raise runtime(f"doctor found {problems} problem(s)")


def _structure_problem(path: Path) -> str | None:
    """Verify the schema and the rows, and report success."""
    try:
        with VaultStore.open_untrusted_snapshot(path) as store:
            snapshot = store.load()
        snapshot.validate_structure()
    except StorageError as error:
        return from_library(error).message
    except FormatError:
        return "the stored rows are structurally invalid"
    print(
        "ok: v1 schema and structure verified without a passphrase "
        f"(format version {FORMAT_VERSION}, generation {snapshot.header.active_generation}, "
        f"{len(snapshot.records)} records)"
    )
    return None


def _report_permissions(found: os.stat_result) -> None:
    if sys.platform == "win32":
        if found.st_file_attributes & stat.FILE_ATTRIBUTE_READONLY:
            print("warning: the vault file is read-only, so changes will fail")
        print("not checked: access control lists on this platform")
    else:
        mode = stat.S_IMODE(found.st_mode) & 0o777
        if mode & 0o077:
            print(f"warning: permissions {mode:o} allow access by other users; run chmod 600")
        else:
            print(f"ok: permissions {mode:o} allow only the owner")
