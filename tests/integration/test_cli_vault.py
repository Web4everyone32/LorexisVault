"""The vault commands of ``lvault`` from end to end."""

import os
import string
import subprocess
import sys
from pathlib import Path

import pytest

from lorexisvault import __version__
from lorexisvault.cli.specs import BY_NAME

from .cli import (
    COMMAND,
    MINIMUM,
    PASSPHRASE,
    Sandbox,
    box,
    expect,
    lines,
    process_environment,
    ready,
    vault_bytes,
)

__all__ = ["box", "ready"]

ENTRY_PASSWORD = "synthetic-entry-password-Zq8"
NOTES = "synthetic-notes-recovery-hint"
USERNAME = "synthetic-user@example.test"
URL = "https://mail.example.test/login"
RECOVERY = "synthetic recovery passphrase 5e8a"


def add_mail(box: Sandbox) -> None:
    result = box.on_vault(
        *("add", "Mail", "--username", USERNAME, "--url", URL),
        *("--tag", "work", "--tag", "email", "--notes"),
        stdin=lines(PASSPHRASE, ENTRY_PASSWORD, ENTRY_PASSWORD, NOTES),
    )
    expect(result, 0)


def test_credential_workflow_round_trips_without_plaintext_on_disk(ready: Sandbox) -> None:
    box = ready
    out = box.plain("unlock").out
    assert "verified 0 entries" in out
    assert "keeps no session" in out

    add_mail(box)
    added = box.plain("add", "--title", "Bank", "--generate", "--length", "32", "--favorite")
    assert "Added entry" in added.out
    # A duplicate title is a conflict and changes nothing.
    expect(box.on_vault("add", "Mail", stdin=lines(PASSPHRASE, "x", "x")), 4)

    bank, mail = box.plain("list").out.splitlines()
    assert bank.endswith("  Bank *")
    assert mail.endswith("  Mail")
    mail_id = mail.split()[0]
    assert len(mail_id) == 8

    [row] = box.plain("list", "--tag", "work").out.splitlines()
    assert "Mail" in row
    [row] = box.plain("list", "--favorites").out.splitlines()
    assert "Bank" in row
    for query in ("MAIL.EXAMPLE", "synthetic-user", "EMAIL", "mail"):
        [row] = box.plain("search", query).out.splitlines()
        assert "Mail" in row
    # Passwords and notes are never searched.
    assert box.plain("search", ENTRY_PASSWORD).out == ""

    shown = box.plain("get", "mail").out
    for text in (
        "title: Mail",
        f"username: {USERNAME}",
        f"url: {URL}",
        f"notes: {NOTES}",
        "tags: email, work",
        "password: ********",
    ):
        assert text in shown
    assert ENTRY_PASSWORD not in shown
    assert f"password: {ENTRY_PASSWORD}" in box.plain("get", mail_id, "--show-password").out
    assert box.plain("get", "Mail", "--field", "password").out == f"{ENTRY_PASSWORD}\n"
    generated = box.plain("get", "Bank", "--field", "password").out.rstrip()
    assert len(generated) == 32
    box.plain("get", "Unknown", code=5)

    # Edit fields, the password, tags, and the favorite mark.
    new = "synthetic-replacement-password-3"
    edited = box.on_vault(
        *("edit", mail_id, "--username", "synthetic-renamed@example.test", "--password"),
        *("--tag", "personal", "--remove-tag", "work", "--favorite"),
        stdin=lines(PASSPHRASE, new, new),
    )
    assert "Updated entry" in expect(edited, 0).out
    shown = box.plain("get", "Mail", "--show-password").out
    for text in (
        "username: synthetic-renamed@example.test",
        f"password: {new}",
        "tags: email, personal",
        "favorite: yes",
        f"notes: {NOTES}",
    ):
        assert text in shown

    # Renaming onto an existing title conflicts.
    box.plain("edit", "Mail", "--title", "Bank", code=4)
    box.plain("edit", "Mail", "--clear-notes")
    assert box.plain("get", "Mail", "--field", "notes").out == "\n"
    box.plain("edit", "Nothing", "--favorite", code=5)

    # Removal needs --yes with --passphrase-stdin, checked before unlocking.
    expect(box.on_vault("remove", "Bank"), 2)
    assert "to the trash" in box.plain("remove", "Bank", "--yes").out
    # A trashed entry no longer matches ordinary selectors.
    box.plain("remove", "Bank", "--yes", code=5)
    assert len(box.plain("list").out.splitlines()) == 1

    # The trashed entry keeps its record until the trash is emptied.
    assert "records: 2" in expect(box.on_vault("status"), 0).out
    box.plain("empty-trash", "--yes")
    assert "records: 1" in expect(box.on_vault("status"), 0).out

    stored = vault_bytes(box.vault)
    for secret in (
        *(PASSPHRASE, ENTRY_PASSWORD, new, NOTES, USERNAME, "synthetic-renamed"),
        *(URL, "Mail", "personal", generated),
    ):
        assert secret.encode() not in stored
    assert PASSPHRASE not in box.transcript


def test_wrong_passphrase_exits_3_without_changes(ready: Sandbox) -> None:
    before = ready.vault.read_bytes()
    wrong = "synthetic-wrong-passphrase"
    for args in (["unlock"], ["list"], ["get", "Mail"], ["rotate-key"]):
        result = expect(ready.on_vault(*args, stdin=lines(wrong)), 3)
        assert "could not unlock" in result.err
    expect(ready.on_vault("add", "Mail", stdin=lines(wrong, "x", "x")), 3)
    expect(ready.on_vault("change-password", stdin=lines(wrong, "n", "n")), 3)
    assert ready.vault.read_bytes() == before
    assert wrong not in ready.transcript


@pytest.mark.parametrize(
    "args",
    [
        ["unlock"],
        ["status"],
        ["add", "Mail"],
        ["get", "Mail"],
        ["list"],
        ["search", "mail"],
        ["edit", "Mail", "--favorite"],
        ["remove", "Mail", "--yes"],
        ["backup", "copy.lvault"],
        ["change-password"],
        ["rotate-key"],
        ["doctor"],
    ],
    ids=lambda args: args[0],
)
def test_missing_vault_exits_5(box: Sandbox, args: list[str]) -> None:
    # status and doctor read no secret, so they get no input lines.
    stdin = "" if args[0] in ("status", "doctor") else lines(PASSPHRASE, "x", "x")
    result = expect(box.on_vault(*args, stdin=stdin), 5)
    if args[0] == "status":
        assert "exists: no" in result.out
    assert not box.vault.exists()


def test_init_refuses_bad_input(box: Sandbox) -> None:
    long = "s" * 1025
    for given, message in (
        ([PASSPHRASE, "synthetic-different"], "do not match"),
        ([PASSPHRASE], "ended before"),
        (["", ""], "1 to 1024 bytes"),
        ([long, long], "1 to 1024 bytes"),
    ):
        result = expect(box.on_vault("init", *MINIMUM, stdin=lines(*given)), 2)
        assert message in result.err
        assert "Unsupported arguments" not in result.err
        assert not box.vault.exists()


def test_init_accepts_the_longest_passphrase_and_announces_the_test_profile(box: Sandbox) -> None:
    limit = "s" * 1024
    result = expect(box.on_vault("init", *MINIMUM, stdin=lines(limit, limit)), 0)
    assert "for automated tests only" in result.err


def test_init_never_replaces_a_vault(ready: Sandbox) -> None:
    before = ready.vault.read_bytes()
    expect(ready.on_vault("init", *MINIMUM, stdin=lines(PASSPHRASE, PASSPHRASE)), 4)
    assert ready.vault.read_bytes() == before


def test_init_creates_missing_parent_directories(box: Sandbox) -> None:
    box.vault = box.dir / "nested" / "deeper" / "v.lvault"
    box.init()
    assert box.vault.is_file()


def test_without_stdin_mode_a_non_terminal_never_prompts(box: Sandbox) -> None:
    result = box.run("--vault", box.vault, "init", stdin=lines(PASSPHRASE, PASSPHRASE))
    assert "--passphrase-stdin" in expect(result, 2).err
    assert not box.vault.exists()


SECRET = "synthetic-argument-secret"


@pytest.mark.parametrize(
    "args",
    [
        ["init", "--passphrase", SECRET],
        ["init", "--kdf-profile", SECRET],
        ["unlock", SECRET],
        ["add"],
        ["add", "--title", "A", "B"],
        ["add", "T", "--length", "12"],
        ["add", "T", "--generate", "--length", "7"],
        ["add", "T", "--password", SECRET],
        ["add", "T", "--tag", ""],
        ["get"],
        ["get", "Mail", "--field", SECRET],
        ["get", "Mail", "--field", "password", "--show-password"],
        ["list", SECRET],
        ["search"],
        ["search", ""],
        ["edit", "Mail"],
        ["edit", "Mail", "--password", "--generate"],
        ["edit", "Mail", "--favorite", "--no-favorite"],
        ["remove"],
        ["generate", "--length", "7"],
        ["generate", "--length", "129"],
        ["generate", "--length", SECRET],
        ["generate", "--no-lowercase", "--no-uppercase", "--no-digits", "--no-symbols"],
        ["backup"],
        ["status", "--yes"],
        ["doctor", SECRET],
        ["version", SECRET],
        ["lock", "--title", SECRET],
        [SECRET],
        ["help", SECRET],
        ["init", "--help", SECRET],
    ],
    ids=lambda args: " ".join(args) or "none",
)
def test_usage_errors_exit_2_without_echoing_input(box: Sandbox, args: list[str]) -> None:
    result = expect(box.on_vault(*args), 2)
    assert result.out == ""
    assert "lvault --help" in result.err
    assert SECRET not in result.err
    assert not box.vault.exists()


def test_every_command_has_help(box: Sandbox) -> None:
    main = expect(box.run("--help"), 0).out
    for name in BY_NAME:
        assert f"  {name} " in main
        shown = expect(box.run(name, "--help"), 0).out
        assert f"Usage: lvault {name}" in shown
        assert "Exit codes" in shown
        assert "kdf-profile" not in shown
        assert box.run(name, "-h").out == shown
        assert expect(box.run("help", name), 0).out == shown
    for args in ([], ["-h"], ["help"]):
        result = expect(box.run(*args), 0)
        assert result.out == main
        assert result.err == ""
    assert "Usage: lvault" in main
    assert "Commands that read no secret" in main
    assert "kdf-profile" not in main
    config = box.run("config", "--help").out
    assert "symbolic link at that path is\nreplaced by a regular file" in config


def test_version_flags_and_their_trailing_arguments(box: Sandbox) -> None:
    for args in (["--version"], ["-V"], ["version"]):
        assert expect(box.run(*args), 0).out == f"lvault {__version__}\n"
    for flag in ("--help", "-h", "--version", "-V"):
        result = expect(box.run(flag, "unexpected-argument"), 2)
        assert result.out == ""
        assert "Unsupported arguments" in result.err


@pytest.mark.skipif(sys.platform == "win32", reason="Windows arguments are always Unicode")
def test_arguments_that_are_not_utf8_are_usage_errors(box: Sandbox) -> None:
    done = subprocess.run([*COMMAND, b"\xff"], capture_output=True, check=False)
    assert done.returncode == 2
    assert b"Unsupported arguments" in done.stderr


def test_generate_needs_no_vault(box: Sandbox) -> None:
    def generate(*args: str) -> str:
        return expect(box.run("generate", *args), 0).out.removesuffix("\n")

    first = generate()
    assert len(first) == 24
    for group in (string.ascii_lowercase, string.ascii_uppercase, string.digits):
        assert set(first) & set(group)
    assert set(first) & set(string.punctuation)
    assert generate() != first
    for length in (8, 128):
        assert len(generate("--length", str(length))) == length
    password = generate("--length=40", "--no-symbols", "--no-uppercase")
    assert len(password) == 40
    assert set(password) <= set(string.ascii_lowercase + string.digits)
    assert generate("--no-lowercase", "--no-uppercase", "--no-symbols").isdigit()
    assert not box.vault.exists()


def platform_directory(box: Sandbox) -> Path:
    name = "LorexisVault" if sys.platform == "win32" else "lorexisvault"
    return box.dir / "data" / name


def test_lock_and_config_need_no_passphrase(box: Sandbox, monkeypatch: pytest.MonkeyPatch) -> None:
    assert "nothing to lock" in expect(box.run("lock"), 0).out
    shown = expect(box.run("config", "--vault", box.vault), 0).out
    assert f"vault: {box.vault}\n" in shown
    assert "vault source: --vault option" in shown
    assert "hidden terminal prompt" in shown
    shown = expect(box.run("--passphrase-stdin", "config"), 0).out
    assert "vault source: platform default" in shown
    assert "standard input" in shown
    assert f"vault: {platform_directory(box) / 'vault.lvault'}\n" in shown

    monkeypatch.setenv("LVAULT_VAULT", str(box.vault))
    shown = expect(box.run("config"), 0).out
    assert "LVAULT_VAULT environment variable" in shown
    assert f"vault: {box.vault}\n" in shown

    # A relative LVAULT_CONFIG is never resolved against the working directory.
    monkeypatch.setenv("LVAULT_CONFIG", "relative-config")
    monkeypatch.chdir(box.dir)
    result = expect(box.run("config", "path"), 2)
    assert "LVAULT_CONFIG must be an absolute path" in result.err
    assert not (box.dir / "relative-config").exists()


def test_status_reads_the_public_header_without_a_passphrase(ready: Sandbox) -> None:
    add_mail(ready)
    shown = expect(ready.on_vault("status"), 0).out
    for text in ("exists: yes", "format version: 1", "key generation: 1", "records: 1"):
        assert text in shown
    other = ready.dir / "not-a-vault"
    other.write_bytes(b"synthetic plain text")
    expect(ready.run("status", "--vault", other), 1)


def test_backup_writes_a_verified_copy_and_never_overwrites(ready: Sandbox) -> None:
    add_mail(ready)
    copy = ready.dir / "copy.lvault"
    expect(ready.on_vault("backup", copy, stdin=lines("synthetic-wrong")), 3)
    assert not copy.exists()
    assert "verified it by unlocking (1 entries)" in ready.plain("backup", copy).out
    before = copy.read_bytes()
    ready.plain("backup", copy, code=4)
    assert copy.read_bytes() == before

    # The copy is a working vault with the same passphrase and contents.
    ready.vault = copy
    assert ready.plain("get", "Mail", "--field", "password").out == f"{ENTRY_PASSWORD}\n"
    assert ENTRY_PASSWORD.encode() not in before
    assert NOTES.encode() not in before


def test_change_password_replaces_the_passphrase(ready: Sandbox) -> None:
    add_mail(ready)
    new = "synthetic-new-vault-passphrase"
    before = ready.vault.read_bytes()
    args = ("change-password", *MINIMUM)
    expect(ready.on_vault(*args, stdin=lines(PASSPHRASE, new, "synthetic-mismatch")), 2)
    assert ready.vault.read_bytes() == before
    result = expect(ready.on_vault(*args, stdin=lines(PASSPHRASE, new, new)), 0)
    assert "Changed the vault passphrase" in result.out
    ready.plain("unlock", code=3)
    result = ready.on_vault("get", "Mail", "--field", "password", stdin=lines(new))
    assert expect(result, 0).out == f"{ENTRY_PASSWORD}\n"
    assert new not in ready.transcript
    assert new.encode() not in vault_bytes(ready.vault)


def test_rotate_key_advances_the_generation_and_keeps_entries(ready: Sandbox) -> None:
    add_mail(ready)
    assert "generation 2" in ready.plain("rotate-key").out
    assert "key generation: 2" in ready.on_vault("status").out
    assert ready.plain("get", "Mail", "--field", "notes").out == f"{NOTES}\n"


def test_doctor_checks_the_file_without_a_passphrase(ready: Sandbox) -> None:
    shown = expect(ready.on_vault("doctor"), 0).out
    for text in (
        "ok: vault file exists",
        "ok: no journal sidecars",
        "ok: v1 schema and structure verified",
    ):
        assert text in shown
    wal = Path(f"{ready.vault}-wal")
    wal.touch()
    assert "error: unexpected -wal sidecar" in expect(ready.on_vault("doctor"), 1).out
    wal.unlink()
    other = ready.dir / "plain.txt"
    other.write_bytes(b"x" * 4096)
    shown = expect(ready.run("doctor", "--vault", other), 1).out
    assert "error: the file is not a LorexisVault vault" in shown


def test_export_verify_and_restore_round_trip(ready: Sandbox) -> None:
    box = ready
    add_mail(box)
    package, restored = box.dir / "vault.age", box.dir / "restored.lvault"
    for first, second in ((RECOVERY, "synthetic-different"), ("", "")):
        expect(box.on_vault("export", package, stdin=lines(PASSPHRASE, first, second)), 2)
        assert not package.exists()
    given = lines(PASSPHRASE, RECOVERY, RECOVERY)
    expect(box.on_vault("export", package, stdin=given), 0)
    stored = package.read_bytes()
    assert stored.startswith(b"age-encryption.org/v1\n-> scrypt ")
    for secret in (PASSPHRASE, RECOVERY, ENTRY_PASSWORD, NOTES, USERNAME):
        assert secret.encode() not in stored
    # Exporting again never replaces the package.
    expect(box.on_vault("export", package, stdin=given), 4)
    assert package.read_bytes() == stored

    def verify(recovery: str, code: int) -> None:
        stdin = lines(recovery, PASSPHRASE)
        expect(box.run("--passphrase-stdin", "verify-package", package, stdin=stdin), code)

    def restore(recovery: str, code: int) -> str:
        args = ("--passphrase-stdin", "restore", package, restored, *MINIMUM)
        return expect(box.run(*args, stdin=lines(recovery, PASSPHRASE)), code).out

    verify(RECOVERY, 0)
    verify("synthetic-wrong-recovery", 3)
    # A malformed recovery passphrase is invalid input, while a well-formed
    # wrong one is an authentication failure.
    for malformed in ("", "r" * 1025):
        verify(malformed, 2)
        restore(malformed, 2)
        assert not restored.exists()
    assert "Restored 1 records" in restore(RECOVERY, 0)
    before = restored.read_bytes()
    restore(RECOVERY, 4)
    assert restored.read_bytes() == before

    box.vault = restored
    assert box.plain("get", "Mail", "--field", "password").out == f"{ENTRY_PASSWORD}\n"
    expect(box.run("--passphrase-stdin", "verify-package", box.dir / "missing.age"), 5)
    assert PASSPHRASE not in box.transcript
    assert RECOVERY not in box.transcript


def test_paths_are_printed_escaped_and_invisible_characters_refused_in_config(
    box: Sandbox,
) -> None:
    # A bidirectional override is a legal file name character everywhere.
    box.vault = box.dir / "a\u202eb.lvault"
    assert "a\\u{202e}b.lvault" in expect(box.on_vault("status"), 5).out
    stdin = lines(PASSPHRASE, PASSPHRASE)
    assert "a\\u{202e}b.lvault" in expect(box.on_vault("init", *MINIMUM, stdin=stdin), 0).out
    result = expect(box.run("config", "set", "vault", box.vault), 2)
    assert "invisible format character" in result.err
    assert "\u202e" not in box.transcript


def test_sidecar_like_destinations_exit_2_without_writing(ready: Sandbox) -> None:
    for name in ("vault.lvault-journal", "vault.lvault-journal.", "vault.lvault-wal "):
        result = ready.plain("backup", f"{ready.dir}{os.sep}{name}", code=2)
        assert "the destination name is reserved" in result.err
    ready.plain("list")
    assert [path.name for path in ready.dir.iterdir()] == ["vault.lvault"]


def test_unread_standard_input_lines_exit_2_before_any_change(ready: Sandbox) -> None:
    box, extra, new = ready, "synthetic-extra-line", "synthetic-new-passphrase-x"
    add_mail(box)
    package = box.dir / "vault.age"
    expect(box.on_vault("export", package, stdin=lines(PASSPHRASE, RECOVERY, RECOVERY)), 0)
    copy, second, restored = (box.dir / name for name in ("copy", "second.age", "restored"))
    before = vault_bytes(box.vault)
    vault = [PASSPHRASE]
    password = [PASSPHRASE, ENTRY_PASSWORD, ENTRY_PASSWORD]
    cases: list[tuple[list[str | Path], list[str]]] = [
        (["unlock"], vault),
        (["list"], vault),
        (["get", "Mail", "--field", "password"], vault),
        (["get", "Mail"], vault),
        (["search", "mail"], vault),
        # A notes line without --notes is the realistic mistake.
        (["add", "New"], password),
        (["add", "New", "--generate"], vault),
        (["edit", "Mail", "--favorite"], vault),
        (["edit", "Mail", "--password"], password),
        (["remove", "Mail", "--yes"], vault),
        (["remove", "Mail", "--purge", "--yes"], vault),
        (["trash"], vault),
        (["untrash", "Mail"], vault),
        (["empty-trash", "--yes"], vault),
        (["history", "Mail"], vault),
        (["history", "Mail", "--clear", "--yes"], vault),
        (["duplicates"], vault),
        (["add", "New", "--field-set", "pin", "--hidden"], [*password, "1234"]),
        (["edit", "Mail", "--field-set", "pin"], [PASSPHRASE, "1234"]),
        (["edit", "Mail", "--category", "Work"], vault),
        (["backup", copy], vault),
        (["export", second], [PASSPHRASE, RECOVERY, RECOVERY]),
        (["change-password", *MINIMUM], [PASSPHRASE, new, new]),
        (["rotate-key"], vault),
        (["verify-package", package], [RECOVERY, PASSPHRASE]),
        (["restore", package, restored, *MINIMUM], [RECOVERY, PASSPHRASE]),
    ]
    for args, given in cases:
        result = expect(box.on_vault(*args, stdin=lines(*given, extra)), 2)
        assert result.out == "", args
        assert "more lines than this command reads" in result.err
        assert vault_bytes(box.vault) == before, args
    assert not any(path.exists() for path in (copy, second, restored))
    assert extra not in box.transcript
    assert ENTRY_PASSWORD not in box.transcript
    # Trailing empty lines are accepted.
    result = box.on_vault("list", stdin=f"{PASSPHRASE}\n\n\r\n")
    assert "Mail" in expect(result, 0).out


def test_init_with_an_unread_line_creates_nothing(box: Sandbox) -> None:
    stdin = lines(PASSPHRASE, PASSPHRASE, "synthetic-extra-line")
    expect(box.on_vault("init", *MINIMUM, stdin=stdin), 2)
    assert not box.vault.exists()


def test_commands_without_prompts_refuse_stray_standard_input(ready: Sandbox) -> None:
    stray = "synthetic-stray-line"
    for args in (
        ["generate"],
        ["status"],
        ["config"],
        ["config", "set", "generate.length", "40"],
        ["doctor"],
        ["lock"],
        ["version"],
        ["completions", "bash"],
    ):
        result = expect(ready.on_vault(*args, stdin=lines(stray)), 2)
        assert result.out == ""
        assert "more lines than this command reads" in result.err
        # Empty lines are still accepted.
        expect(ready.on_vault(*args, stdin="\n"), 0)
        if len(args) == 4:
            expect(ready.run("config", "unset", "generate.length"), 0)
    assert stray not in ready.transcript


def test_config_manages_non_secret_settings(box: Sandbox) -> None:
    file = platform_directory(box) / "config"
    assert expect(box.run("config", "path"), 0).out == f"{file}\n"
    keys = expect(box.run("config", "keys"), 0).out
    assert "vault " in keys
    assert "generate.length " in keys
    shown = expect(box.run("config"), 0).out
    assert "(not present)" in shown
    assert "generate.length: 24 (built-in default)" in shown
    expect(box.run("config", "get", "vault"), 5)

    # Invalid input writes nothing and is never echoed.
    secret = "synthetic-config-secret"
    for args in (
        ["set", secret, "x"],
        ["get", secret],
        ["unset", secret],
        ["set", "vault", f"{secret}-relative"],
        ["set", "vault", ""],
        ["set", "generate.length", "7"],
        ["set", "generate.length", secret],
        ["set", "vault"],
        [secret],
        ["path", secret],
    ):
        assert expect(box.run("config", *args), 2).out == ""
    assert secret not in box.transcript
    assert not file.exists()

    # A configured path is used when --vault and LVAULT_VAULT are absent.
    configured = box.dir / "configured.lvault"
    expect(box.run("config", "set", "vault", configured), 0)
    assert file.is_file()
    assert expect(box.run("config", "get", "vault"), 0).out == f"{configured}\n"
    shown = expect(box.run("config"), 0).out
    assert "vault source: configuration file" in shown
    assert f"vault: {configured}\n" in shown
    stdin = lines(PASSPHRASE, PASSPHRASE)
    expect(box.run("--passphrase-stdin", "init", *MINIMUM, stdin=stdin), 0)
    assert configured.is_file()
    assert "vault source: --vault option" in box.on_vault("config").out

    # A value with surrounding whitespace is refused, not stored and trimmed.
    for value in (" 40", "40 ", "40\u00a0"):
        result = expect(box.run("config", "set", "generate.length", value), 2)
        assert "whitespace" in result.err
    expect(box.run("config", "set", "generate.length", "40"), 0)
    assert len(box.run("generate").out) == 41
    assert len(box.run("generate", "--length", "12").out) == 13
    assert "generate.length: 40 (configuration file)" in box.run("config").out
    text = file.read_text("utf-8")
    assert "generate.length = 40" in text
    assert PASSPHRASE not in text
    assert [path.name for path in file.parent.iterdir()] == ["config"]

    # A malformed file is an error naming the line, never a silent fallback.
    file.write_text(f"vault = {configured}\ngenerate.length = 7\n", "utf-8")
    for command in (["config"], ["generate"], ["config", "get", "vault"]):
        assert "line 2" in expect(box.run(*command), 1).err
    expect(box.run("--passphrase-stdin", "status"), 1)
    # path and unset still work.
    expect(box.run("config", "path"), 0)
    assert "Removed generate.length" in expect(box.run("config", "unset", "generate.length"), 0).out
    expect(box.run("config"), 0)
    assert "was not set" in expect(box.run("config", "unset", "generate.length"), 0).out
    expect(box.run("config", "unset", "vault"), 0)
    expect(box.run("config", "get", "vault"), 5)


def test_a_vault_written_by_the_rust_program_is_read(box: Sandbox) -> None:
    from tests.helpers import RUST, rust_manifest

    box.vault.write_bytes((RUST / "rust-minimum.sqlite").read_bytes())
    assert rust_manifest()
    result = box.on_vault("unlock", stdin=lines("public synthetic rust vault passphrase"))
    assert "Unlocked the vault" in expect(result, 0).out


def test_the_program_runs_as_its_own_process_without_the_desktop(ready: Sandbox) -> None:
    """Real standard streams, and no Qt module for the command line."""
    add_mail(ready)
    done = subprocess.run(
        [*COMMAND, "--vault", ready.vault, "--passphrase-stdin", "get", "Mail"],
        input=lines(PASSPHRASE).encode(),
        capture_output=True,
        env=process_environment(ready.dir),
        check=False,
    )
    assert done.returncode == 0
    assert done.stderr == b""
    assert b"title: Mail\n" in done.stdout
    probe = "import sys, lorexisvault.cli.main; print([m for m in sys.modules if 'PySide' in m])"
    done = subprocess.run([sys.executable, "-c", probe], capture_output=True, check=True)
    assert done.stdout.strip() == b"[]"
