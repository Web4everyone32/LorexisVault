"""The parts of ``lvault`` that need no vault."""

import sys
from collections import deque
from pathlib import Path

import pytest

from lorexisvault.cli import config, errors, locations
from lorexisvault.cli.completions import quoted, script, zsh_item
from lorexisvault.cli.context import Scope, select
from lorexisvault.cli.entry_commands import live_title_exists
from lorexisvault.cli.errors import CliError, Exit
from lorexisvault.cli.locations import Source
from lorexisvault.cli.parser import Parsed, parse
from lorexisvault.cli.prompt import Prompter, split_lines
from lorexisvault.cli.specs import Opt
from lorexisvault.cli.text import display, display_lines, path_text
from lorexisvault.cli.vault_commands import verify_new_backup
from lorexisvault.core import VaultError, VaultErrorKind
from lorexisvault.crypto import SecretBuffer
from lorexisvault.entries import Entry, EntryError
from lorexisvault.entries.errors import EntryErrorKind, EntryField
from lorexisvault.recovery import (
    RecoveryError,
    RecoveryErrorKind,
    TransferError,
    TransferErrorKind,
)
from lorexisvault.storage import StorageError, StorageErrorKind
from lorexisvault.utilities.errors import IoKind, KindError
from lorexisvault.vault_format.v1 import RecordId

ROOT = "C:\\" if sys.platform == "win32" else "/"
ABSOLUTE = str(Path(ROOT, "synthetic", "vault.lvault"))
unix_only = pytest.mark.skipif(sys.platform == "win32", reason="needs Unix")


class failing:  # noqa: N801 - used like a function
    """Require a :class:`CliError` with this code."""

    def __init__(self, code: Exit) -> None:
        self.code = code
        self.message = ""

    def __enter__(self) -> "failing":
        return self

    def __exit__(self, kind: object, error: BaseException | None, _: object) -> bool:
        assert isinstance(error, CliError), error
        assert error.code is self.code
        assert error.__context__ is None or error.__suppress_context__
        self.message = error.message
        return True


OPTIONS = (Opt("--title", True), Opt("--yes"), Opt("--tag", True, True), Opt("--help"))


def parsed(*args: str, positionals: int = 2) -> Parsed:
    return parse(args, OPTIONS, positionals)


def test_parses_values_flags_and_positionals() -> None:
    found = parsed("one", "--title", "T", "--tag=a", "--tag", "b", "--yes", "--", "--x")
    assert found.value("--title") == "T"
    assert found.values("--tag") == ["a", "b"]
    assert found.has("--yes")
    assert found.positionals == ("one", "--x")
    assert parsed("--title", "--yes").value("--title") == "--yes"
    assert parsed("--title=").value("--title") == ""
    assert parsed("-h").has("--help")
    assert parsed("-").positionals == ("-",)


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--unknown"], "Unsupported arguments. "),
        (["--titl", "x"], "Unsupported arguments. "),
        (["-x"], "Unsupported arguments. "),
        (["-hx"], "Unsupported arguments. "),
        (["--title"], "--title needs a value"),
        (["--title", "a", "--title", "b"], "--title given more than once"),
        (["--yes", "--yes"], "--yes given more than once"),
        (["--yes=1"], "--yes takes no value"),
        (["a", "b", "c"], "too many arguments"),
        (["--synthetic-secret-flag=synthetic-secret"], "Unsupported arguments. "),
    ],
)
def test_rejects_wrong_options_without_echoing_them(args: list[str], message: str) -> None:
    with failing(Exit.USAGE) as caught:
        parsed(*args)
    assert message in caught.message
    assert "synthetic-secret" not in caught.message


def test_values_that_are_not_utf8_are_refused() -> None:
    found = parsed("\udcff", "--title", "\udcff")
    with failing(Exit.USAGE):
        found.value("--title")
    with failing(Exit.USAGE):
        found.positional(0, "entry selector")
    assert found.raw("--title") == "\udcff"


def test_display_escapes_control_and_invisible_characters() -> None:
    assert display("a\x1b[2Jb\n") == "a\\u{1b}[2Jb\\n"
    assert display("plain é") == "plain é"
    assert display("a\u202eb\u200bc") == "a\\u{202e}b\\u{200b}c"
    assert display_lines("one\n\ttwo\x1b]0;t\x07") == "one\n\ttwo\\u{1b}]0;t\\u{7}"
    path = Path("synthetic/a\x1b]0;x\x07b\u202e.lvault")
    assert path_text(path).endswith("a\\u{1b}]0;x\\u{7}b\\u{202e}.lvault")


# Locations


def unread() -> Path | None:
    raise AssertionError("the configuration was read")


def test_the_vault_path_comes_from_the_first_source_that_has_one() -> None:
    env = {"LVAULT_VAULT": "env.lvault"}
    assert locations.vault_path("flag", unread, env) == (Path("flag"), Source.FLAG)
    assert locations.vault_path(None, unread, env) == (Path("env.lvault"), Source.ENV)
    found = locations.vault_path(None, lambda: Path("configured"), {})
    assert found == (Path("configured"), Source.CONFIG)

    def broken() -> Path | None:
        raise errors.runtime("synthetic")

    with failing(Exit.RUNTIME):
        locations.vault_path(None, broken, {})


def test_empty_and_relative_locations_are_not_used() -> None:
    with failing(Exit.USAGE):
        locations.vault_path("", unread, {})
    relative = dict.fromkeys(("APPDATA", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "HOME"), "relative")
    for env in ({}, {"LVAULT_VAULT": ""}, relative):
        with failing(Exit.RUNTIME):
            locations.vault_path(None, lambda: None, env)
        with failing(Exit.RUNTIME):
            locations.config_path(env)


def test_the_configuration_file_can_be_named_by_an_absolute_path() -> None:
    assert locations.config_path({"LVAULT_CONFIG": ABSOLUTE}) == Path(ABSOLUTE)
    with failing(Exit.USAGE) as caught:
        locations.config_path({"LVAULT_CONFIG": "custom.conf"})
    assert "absolute" in caught.message


def test_platform_defaults() -> None:
    def defaults(**env: str) -> tuple[Path, Path]:
        vault, source = locations.vault_path(None, lambda: None, env)
        assert source is Source.DEFAULT
        return vault, locations.config_path(env)

    if sys.platform == "win32":
        base = Path(r"C:\Data\LorexisVault")
        assert defaults(APPDATA=r"C:\Data") == (base / "vault.lvault", base / "config")
    else:
        found = defaults(XDG_DATA_HOME="/data", XDG_CONFIG_HOME="/conf", HOME="/home/u")
        assert found == (
            Path("/data/lorexisvault/vault.lvault"),
            Path("/conf/lorexisvault/config"),
        )
        assert defaults(HOME="/home/u") == (
            Path("/home/u/.local/share/lorexisvault/vault.lvault"),
            Path("/home/u/.config/lorexisvault/config"),
        )


# Configuration


def test_parses_known_keys_comments_and_blank_lines() -> None:
    found = config.parse(f"# comment\n\n  vault = {ABSOLUTE}  \r\ngenerate.length=40\n")
    assert found == config.Config(Path(ABSOLUTE), 40)
    assert found.get("generate.length") == "40"
    assert config.parse("") == config.Config()


@pytest.mark.parametrize(
    ("text", "line"),
    [
        ("synthetic-secret = x\n", 1),
        ("generate.length = 9\ngenerate.length = 10\n", 2),
        ("# ok\nno equals sign here\n", 2),
        ("vault = relative/path\n", 1),
        ("vault =\n", 1),
        ("generate.length = 7\n", 1),
        ("generate.length = 129\n", 1),
        ("generate.length = twelve\n", 1),
        ("generate.length = 1_0\n", 1),
        ("generate.length = ١٢\n", 1),
        (f"vault = {ABSOLUTE}-journal\n", 1),
        (f"vault = {ABSOLUTE}{'x' * 4096}\n", 1),
        *((f"vault = {ABSOLUTE}{char}x\n", 1) for char in "\x1b\u202e\u200b\u2066\ufeff\xad"),
    ],
)
def test_rejects_invalid_lines_by_number(text: str, line: int) -> None:
    with pytest.raises(config.ConfigError) as caught:
        config.parse(text)
    assert caught.value.line == line
    message = caught.value.at(Path("cfg")).message
    assert "synthetic-secret" not in message
    assert "twelve" not in message


def test_set_and_unset_rewrite_only_the_key() -> None:
    text = config.set_in("# keep me\ngenerate.length = 12\n", "generate.length", "30")
    assert text == "# keep me\ngenerate.length = 30\n"
    text = config.set_in(text, "vault", ABSOLUTE)
    assert config.parse(text) == config.Config(Path(ABSOLUTE), 30)
    text, removed = config.unset_in(text, "generate.length")
    assert removed
    assert text == f"# keep me\nvault = {ABSOLUTE}\n"
    assert config.unset_in(text, "generate.length") == (text, False)
    assert config.set_in("", "vault", ABSOLUTE).startswith("# LorexisVault CLI configuration")
    # A malformed file can be repaired.
    assert config.unset_in("generate.length = 7\n", "generate.length") == ("", True)


@pytest.fixture
def file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "nested" / "config"
    monkeypatch.setenv("LVAULT_CONFIG", str(path))
    return path


def test_values_with_surrounding_whitespace_are_refused(file: Path) -> None:
    for value in (" 12", "12 ", "\t12", "12\u00a0", "\u200312", "12\u3000"):
        with failing(Exit.USAGE) as caught:
            config.store("generate.length", value)
        assert "12" not in caught.message
    assert not file.exists()
    config.store("vault", f"{ABSOLUTE} with inner space")
    assert config.get("vault") == f"{ABSOLUTE} with inner space"


def test_the_file_is_replaced_without_leaving_temporary_files(file: Path) -> None:
    config.store("generate.length", "10")
    config.store("generate.length", "11")
    assert file.read_bytes().endswith(b"\ngenerate.length = 11\n")
    assert [path.name for path in file.parent.iterdir()] == ["config"]
    if sys.platform != "win32":
        assert file.stat().st_mode & 0o077 == 0


def test_a_file_that_cannot_be_read_or_replaced_is_reported(file: Path) -> None:
    (file / "occupied").mkdir(parents=True)
    with failing(Exit.RUNTIME) as caught:
        config.store("generate.length", "10")
    assert "could not read the configuration file" in caught.message
    with failing(Exit.RUNTIME) as caught:
        config._write(file, "x\n")
    assert "could not write the configuration file" in caught.message
    assert [path.name for path in file.parent.iterdir()] == ["config"]


@pytest.mark.parametrize("data", [b"#" * (64 * 1024 + 1), b"# \xff\n"])
def test_an_oversized_or_undecodable_file_is_refused(file: Path, data: bytes) -> None:
    file.parent.mkdir()
    file.write_bytes(data)
    with failing(Exit.RUNTIME):
        config.load()


@unix_only
def test_a_symbolic_link_is_replaced_by_a_regular_file(file: Path) -> None:
    file.parent.mkdir()
    target = file.parent / "target"
    target.write_text("generate.length = 9\n")
    file.symlink_to(target)
    config.store("generate.length", "10")
    assert not file.is_symlink()
    assert target.read_text() == "generate.length = 9\n"
    assert file.read_text() == "generate.length = 10\n"


# Prompts


class FakeConsole:
    """A scripted terminal that records every prompt."""

    def __init__(
        self,
        terminal: bool,
        *,
        hidden: tuple[str, ...] = (),
        visible: tuple[str, ...] = (),
        stdin: bytes = b"",
    ) -> None:
        self.terminal = terminal
        self.hidden = deque(hidden)
        self.visible = deque(visible)
        self.stdin = stdin
        self.hidden_prompts: list[str] = []
        self.line_prompts: list[str] = []
        self.reads = 0

    def stdin_is_terminal(self) -> bool:
        return self.terminal

    def read_hidden(self, prompt: str) -> str:
        self.hidden_prompts.append(prompt)
        if not self.hidden:
            raise OSError("synthetic")
        return self.hidden.popleft()

    def read_line(self, prompt: str) -> str:
        self.line_prompts.append(prompt)
        return self.visible.popleft()

    def read_stdin(self, limit: int) -> SecretBuffer:
        self.reads += 1
        return SecretBuffer(self.stdin[:limit])


def test_lines_split_on_newlines_and_strip_carriage_returns() -> None:
    for data, expected in (
        (b"", []),
        (b"a", ["a"]),
        (b"a\n", ["a"]),
        (b"a\r\nb\r\n", ["a", "b"]),
        (b"a\n\nb", ["a", "", "b"]),
        (b"\n", [""]),
        ("a\u2028b\x0cc\n".encode(), ["a\u2028b\x0cc"]),
    ):
        assert list(split_lines(data)) == expected
    with failing(Exit.USAGE):
        split_lines(b"\xff\n")


def test_interactive_prompts_are_hidden_and_issued_in_order() -> None:
    console = FakeConsole(True, hidden=("synthetic-one", "synthetic-two"))
    prompter = Prompter(False, console)
    prompter.ensure_available()
    assert prompter.secret("Vault passphrase: ", "vault passphrase") == "synthetic-one"
    assert prompter.secret("Recovery passphrase: ", "recovery") == "synthetic-two"
    assert console.hidden_prompts == ["Vault passphrase: ", "Recovery passphrase: "]
    assert console.line_prompts == []
    prompter.ensure_consumed()
    assert console.reads == 0


def test_a_new_secret_is_asked_for_twice_without_a_retry() -> None:
    console = FakeConsole(True, hidden=("synthetic-new", "synthetic-new", "synthetic-other", "x"))
    prompter = Prompter(False, console)
    assert prompter.new_secret("New: ", "Confirm: ", "new vault passphrase") == "synthetic-new"
    assert console.hidden_prompts == ["New: ", "Confirm: "]
    with failing(Exit.USAGE) as caught:
        prompter.new_secret("New: ", "Confirm: ", "new vault passphrase")
    assert "do not match" in caught.message
    assert "synthetic" not in caught.message
    assert len(console.hidden_prompts) == 4


def test_a_non_terminal_is_refused_before_any_read() -> None:
    console = FakeConsole(False, hidden=("synthetic-unused",), stdin=b"synthetic\n")
    prompter = Prompter(False, console)
    with failing(Exit.USAGE) as caught:
        prompter.ensure_available()
    assert "--passphrase-stdin" in caught.message
    with failing(Exit.USAGE):
        prompter.secret("Vault passphrase: ", "vault passphrase")
    with failing(Exit.USAGE):
        prompter.confirm("Remove?")
    assert (console.hidden_prompts, console.line_prompts, console.reads) == ([], [], 0)


def test_a_terminal_read_failure_is_a_runtime_error() -> None:
    with failing(Exit.RUNTIME):
        Prompter(False, FakeConsole(True)).secret("Vault passphrase: ", "vault passphrase")


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        ("y\n", True),
        ("YES\r\n", True),
        (" yes \n", True),
        ("n\n", False),
        ("\n", False),
        ("yep\n", False),
        ("", False),
    ],
)
def test_confirm_accepts_only_yes(answer: str, expected: bool) -> None:
    console = FakeConsole(True, visible=(answer,))
    assert Prompter(False, console).confirm("Remove entry?") is expected
    assert console.line_prompts == ["Remove entry? [y/N] "]


def test_confirm_needs_interactive_mode() -> None:
    console = FakeConsole(True, visible=("y\n",))
    with failing(Exit.USAGE):
        Prompter(True, console).confirm("Remove?")
    assert console.line_prompts == []


def test_stdin_mode_reads_standard_input_once_without_prompting() -> None:
    console = FakeConsole(True, stdin=b"synthetic-a\r\nsynthetic-a\n")
    prompter = Prompter(True, console)
    assert prompter.new_secret("New: ", "Confirm: ", "new vault passphrase") == "synthetic-a"
    prompter.ensure_consumed()
    assert console.reads == 1
    assert console.hidden_prompts == []


def test_stdin_mode_reports_missing_lines_by_label() -> None:
    prompter = Prompter(True, FakeConsole(False, stdin=b"synthetic-only\n"))
    with failing(Exit.USAGE) as caught:
        prompter.new_secret("New: ", "Confirm: ", "new vault passphrase")
    assert "new vault passphrase confirmation" in caught.message


def test_unread_lines_are_rejected_unless_empty() -> None:
    prompter = Prompter(True, FakeConsole(False, stdin=b"synthetic-p\nsynthetic-extra\n"))
    prompter.secret("Vault passphrase: ", "vault passphrase")
    with failing(Exit.USAGE) as caught:
        prompter.ensure_consumed()
    assert "synthetic" not in caught.message
    prompter = Prompter(True, FakeConsole(False, stdin=b"synthetic-p\n\n\r\n"))
    prompter.secret("Vault passphrase: ", "vault passphrase")
    prompter.ensure_consumed()


def test_commands_without_prompts_reject_piped_input() -> None:
    with failing(Exit.USAGE) as caught:
        Prompter(True, FakeConsole(False, stdin=b"synthetic-stray\n")).ensure_no_input()
    assert "synthetic" not in caught.message
    Prompter(True, FakeConsole(False, stdin=b"\n\r\n")).ensure_no_input()
    # Interactive mode and a terminal on standard input read nothing.
    for stdin_mode, terminal in ((False, False), (True, True)):
        console = FakeConsole(terminal, stdin=b"synthetic-stray\n")
        Prompter(stdin_mode, console).ensure_no_input()
        assert console.reads == 0


def test_oversized_standard_input_is_rejected() -> None:
    console = FakeConsole(False, stdin=b"a" * (1024 * 1024 + 1))
    with failing(Exit.USAGE):
        Prompter(True, console).secret("Vault passphrase: ", "vault passphrase")


# Selection


def record(first: int) -> RecordId:
    return RecordId(bytes([first]) + b"\x11" * 15)


def test_selection_by_id_prefix_and_title() -> None:
    entries = [
        (record(0xAA), Entry("Mail", 0)),
        (record(0xAB), Entry("mail", 0)),
        (record(0xCD), Entry("Bank", 0)),
    ]
    for selector, index in (
        ("aa111111", 0),
        ("AA111111", 0),
        (record(0xCD).hex(), 2),
        ("Mail", 0),
        ("bank", 2),
    ):
        assert select(entries, selector, Scope.LIVE) is entries[index]
    with failing(Exit.USAGE):
        select(entries, "MAIL", Scope.LIVE)
    for missing in ("missing", "aa11111", "aa11111g"):
        with failing(Exit.NOT_FOUND):
            select(entries, missing, Scope.LIVE)
    # A title that looks like another entry's identifier is ambiguous.
    shadowed = [(record(0xAA), Entry("Mail", 0)), (record(0xCD), Entry("aa111111", 0))]
    with failing(Exit.USAGE):
        select(shadowed, "aa111111", Scope.LIVE)


def test_selection_respects_the_trash_scope() -> None:
    old = Entry("Old", 0)
    old.trash(5)
    entries = [(record(0xAA), Entry("Mail", 0)), (record(0xBB), old)]
    for selector, scope in (("Old", Scope.LIVE), ("Mail", Scope.TRASHED)):
        with failing(Exit.NOT_FOUND):
            select(entries, selector, scope)
    assert select(entries, "old", Scope.TRASHED) is entries[1]
    assert select(entries, "bb111111", Scope.ALL) is entries[1]
    assert select(entries, "Mail", Scope.ALL) is entries[0]


def test_restoring_detects_a_live_entry_with_the_same_title() -> None:
    trashed, live = Entry("Mail", 0), Entry("Mail", 0)
    trashed.trash(1)
    entries = [(record(0xAA), trashed), (record(0xAB), live)]
    assert live_title_exists(entries, record(0xAA), "Mail")
    live.trash(1)
    assert not live_title_exists(entries, record(0xAA), "Mail")


def test_a_backup_that_fails_verification_is_removed(tmp_path: Path) -> None:
    def broken() -> int:
        raise errors.runtime("the backup was written but failed verification")

    copy = tmp_path / "copy.lvault"
    copy.write_bytes(b"synthetic backup bytes")
    assert verify_new_backup(copy, lambda: 7) == 7
    assert copy.exists()
    with failing(Exit.RUNTIME) as caught:
        verify_new_backup(copy, broken)
    assert "failed verification; the unverified copy was removed" in caught.message
    assert not copy.exists()
    with failing(Exit.RUNTIME) as caught:
        verify_new_backup(tmp_path / "never-written.lvault", broken)
    assert "could not be removed" in caught.message
    assert "never-written.lvault" in caught.message


# Errors


def invalid_field(field: EntryField) -> EntryError:
    return EntryError(EntryErrorKind.INVALID_FIELD, field)


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (VaultError(VaultErrorKind.UNLOCK_FAILED), Exit.AUTH),
        (VaultError(VaultErrorKind.INVALID_PASSPHRASE), Exit.AUTH),
        (VaultError(VaultErrorKind.CONFLICT), Exit.CONFLICT),
        (VaultError(VaultErrorKind.RECORD_NOT_FOUND), Exit.NOT_FOUND),
        (VaultError(VaultErrorKind.INTEGRITY_FAILURE), Exit.RUNTIME),
        (VaultError(VaultErrorKind.FORMAT), Exit.RUNTIME),
        (VaultError(VaultErrorKind.TOO_MANY_RECORDS), Exit.RUNTIME),
        (VaultError(VaultErrorKind.GENERATION_EXHAUSTED), Exit.RUNTIME),
        (StorageError(StorageErrorKind.ALREADY_EXISTS), Exit.CONFLICT),
        (StorageError(StorageErrorKind.CONFLICT), Exit.CONFLICT),
        (StorageError(StorageErrorKind.NOT_FOUND), Exit.NOT_FOUND),
        (StorageError(StorageErrorKind.WRONG_FORMAT), Exit.RUNTIME),
        (StorageError(StorageErrorKind.UNSUPPORTED_VERSION), Exit.RUNTIME),
        (StorageError(StorageErrorKind.INVALID_SCHEMA), Exit.RUNTIME),
        (StorageError(StorageErrorKind.BUSY), Exit.RUNTIME),
        (StorageError(StorageErrorKind.FORMAT), Exit.RUNTIME),
        (StorageError(StorageErrorKind.IO, IoKind.PERMISSION_DENIED), Exit.RUNTIME),
        (StorageError(StorageErrorKind.SQLITE, 11), Exit.RUNTIME),
        (StorageError(StorageErrorKind.RESERVED_NAME), Exit.USAGE),
        (RecoveryError(RecoveryErrorKind.DECRYPTION_FAILED), Exit.AUTH),
        (RecoveryError(RecoveryErrorKind.INVALID_PASSPHRASE), Exit.USAGE),
        (RecoveryError(RecoveryErrorKind.TOO_LARGE), Exit.RUNTIME),
        (RecoveryError(RecoveryErrorKind.IO, IoKind.NOT_FOUND), Exit.RUNTIME),
        (TransferError(TransferErrorKind.ALREADY_EXISTS), Exit.CONFLICT),
        (
            TransferError(
                TransferErrorKind.RECOVERY, RecoveryError(RecoveryErrorKind.INVALID_PASSPHRASE)
            ),
            Exit.USAGE,
        ),
        # A malformed vault passphrase stays an authentication failure.
        (
            TransferError(TransferErrorKind.VAULT, VaultError(VaultErrorKind.INVALID_PASSPHRASE)),
            Exit.AUTH,
        ),
        (invalid_field(EntryField.TITLE), Exit.USAGE),
        (invalid_field(EntryField.CUSTOM_FIELD_NAME), Exit.USAGE),
        (EntryError(EntryErrorKind.TOO_MANY_TAGS), Exit.USAGE),
        (EntryError(EntryErrorKind.TRUNCATED), Exit.RUNTIME),
        (EntryError(EntryErrorKind.UNSORTED_CUSTOM_FIELDS), Exit.RUNTIME),
    ],
)
def test_library_errors_map_to_documented_codes(error: KindError, code: Exit) -> None:  # type: ignore[type-arg]
    assert errors.from_library(error).code is code


@pytest.mark.parametrize("kind", [*VaultErrorKind, *StorageErrorKind, *RecoveryErrorKind])
def test_every_failure_has_its_own_message(
    kind: VaultErrorKind | StorageErrorKind | RecoveryErrorKind,
) -> None:
    fallback = errors.from_library(KindError(kind)).message
    error: VaultError | StorageError | RecoveryError
    match kind:
        case VaultErrorKind():
            error = VaultError(kind)
        case StorageErrorKind():
            error = StorageError(kind, 11 if kind is StorageErrorKind.SQLITE else IoKind.OTHER)
        case RecoveryErrorKind():
            error = RecoveryError(kind, IoKind.OTHER)
    assert errors.from_library(error).message != fallback


def test_refused_entries_say_that_nothing_changed() -> None:
    for kind in (EntryErrorKind.TOO_LARGE, EntryErrorKind.TOO_MANY_CUSTOM_FIELDS):
        error = errors.from_library(EntryError(kind))
        assert error.code is Exit.USAGE
        assert "nothing was changed" in error.message
        assert "Unsupported arguments" not in error.message
    reserved = errors.from_library(StorageError(StorageErrorKind.RESERVED_NAME)).message
    assert reserved == (
        "the destination name is reserved (it looks like a SQLite sidecar or a temporary file)"
    )


def test_completion_scripts_quote_their_words() -> None:
    assert quoted("it's", "''") == "'it''s'"
    assert zsh_item("a", "b:c") == "'a:b\\:c'"
    assert script("synthetic") is None
