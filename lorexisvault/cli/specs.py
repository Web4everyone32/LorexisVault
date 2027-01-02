"""The command table, its options, and the help text."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Opt:
    """One accepted option of a command."""

    name: str
    takes_value: bool = False
    repeatable: bool = False

    @property
    def key(self) -> str:
        """The name as an identifier."""
        return self.name.removeprefix("--").replace("-", "_")


def _flag(name: str) -> Opt:
    return Opt(name)


def _value(name: str) -> Opt:
    return Opt(name, takes_value=True)


def _repeated(name: str) -> Opt:
    return Opt(name, takes_value=True, repeatable=True)


GLOBAL = (_value("--vault"), _flag("--passphrase-stdin"), _flag("--help"))
"""Options accepted by every command."""

KDF_PROFILE = _value("--kdf-profile")
"""Selects the smallest accepted Argon2id profile, so automated tests run
quickly. It prints a warning and is never shown in help or completions."""

GENERATOR_OPTIONS = (
    _value("--length"),
    _flag("--no-lowercase"),
    _flag("--no-uppercase"),
    _flag("--no-digits"),
    _flag("--no-symbols"),
)
"""Shared by ``add``, ``edit``, and ``generate``."""

ADD_OPTIONS = (
    _value("--title"),
    _value("--username"),
    _value("--url"),
    _repeated("--tag"),
    _value("--category"),
    _flag("--favorite"),
    _flag("--notes"),
    _repeated("--field-set"),
    _flag("--hidden"),
    _flag("--generate"),
    *GENERATOR_OPTIONS,
)

EDIT_OPTIONS = (
    _value("--title"),
    _value("--username"),
    _value("--url"),
    _flag("--password"),
    _flag("--generate"),
    _flag("--notes"),
    _flag("--clear-notes"),
    _flag("--favorite"),
    _flag("--no-favorite"),
    _repeated("--tag"),
    _repeated("--remove-tag"),
    _flag("--clear-tags"),
    _value("--category"),
    _flag("--clear-category"),
    _repeated("--field-set"),
    _flag("--hidden"),
    _repeated("--field-remove"),
    *GENERATOR_OPTIONS,
)

_GLOBAL_HELP = """

Global options:
  --vault PATH          Vault file (default: LVAULT_VAULT, then lvault config, then the platform default)
  --passphrase-stdin    Read secrets from standard input, one line per prompt
  -h, --help            Print this help

Exit codes: 0 ok, 1 runtime or vault error, 2 usage error or invalid input,
3 authentication failure, 4 conflict or already exists, 5 not found.

Exit code 2 also covers an empty or over-1024-byte new passphrase, a
mismatched confirmation, a malformed recovery passphrase, and unread standard
input lines. A wrong passphrase exits 3."""


@dataclass(frozen=True, slots=True)
class CommandSpec:
    name: str
    options: tuple[Opt, ...]
    positionals: int
    """How many positional arguments are accepted."""
    usage: str
    about: str
    body: str

    @property
    def help(self) -> str:
        return f"{self.about}\n\nUsage: {self.usage}\n\n{self.body}{_GLOBAL_HELP}"


COMMANDS = (
    CommandSpec(
        "init",
        (KDF_PROFILE,),
        0,
        "lvault init [--vault PATH]",
        "Create a new, empty vault.",
        """Prompts: new vault passphrase, confirmation.

Creates the parent directory if needed. Fails with exit code 4 if the vault
file or its journal already exists. New vaults use Argon2id with 256 MiB,
three passes, and four lanes.""",
    ),
    CommandSpec(
        "unlock",
        (),
        0,
        "lvault unlock",
        "Verify the passphrase and every entry, then report the entry count.",
        """Prompts: vault passphrase.

lvault has no background agent or session. Each command that reads or
changes entries asks for the passphrase and authenticates on its own, and
its keys are wiped when it exits.""",
    ),
    CommandSpec(
        "lock",
        (),
        0,
        "lvault lock",
        "Explain that no session is held. Always succeeds.",
        """lvault keeps no unlocked session, so there is nothing to lock.""",
    ),
    CommandSpec(
        "status",
        (),
        0,
        "lvault status",
        "Show the vault path, format version, key generation, and record count.",
        """Needs no passphrase. The generation and record count are read from public
rows and are not authenticated. Exits 5 if the vault does not exist.""",
    ),
    CommandSpec(
        "add",
        ADD_OPTIONS,
        1,
        "lvault add <TITLE> [options]",
        "Add a credential entry.",
        """Options:
  --title TITLE         Title, instead of the positional argument (1-256 characters)
  --username NAME       Username
  --url URL             URL
  --tag TAG             Tag; repeat for more
  --category LABEL      Category (one per entry, up to 64 bytes)
  --favorite            Mark as a favorite
  --notes               Prompt for one line of notes
  --field-set NAME      Add a custom field and prompt for its value; repeat for more
  --hidden              Make the --field-set fields hidden
  --generate            Generate the password instead of prompting
  --length N            Generated length, 8-128 (default 24, or the
                        generate.length setting of lvault config)
  --no-lowercase, --no-uppercase, --no-digits, --no-symbols
                        Leave a character class out of the generated password

Prompts: vault passphrase; entry password and confirmation (unless
--generate; an empty line stores no password); notes (with --notes); one
value per --field-set, in argument order.

Custom field values are read like secrets, never from arguments. Text fields
are shown by get; hidden fields are shown only on request. An entry holds at
most 32 custom fields and 64 KiB in total; a larger entry exits 2.

Titles must be unique across live and trashed entries: an existing title
exits 4.""",
    ),
    CommandSpec(
        "get",
        (
            _flag("--show-password"),
            _value("--field"),
            _value("--custom"),
        ),
        1,
        "lvault get <ID|TITLE> [--show-password | --field NAME | --custom NAME]",
        "Show one entry. The password is hidden unless requested.",
        """Options:
  --show-password       Include the password and hidden custom fields
  --field NAME          Print only one field: id, title, username, password, url,
                        notes, category
  --custom NAME         Print only the value of one custom field

Prompts: vault passphrase.

Stored values are printed with control and invisible format characters
escaped. --field password and --custom on a hidden field print the value
exactly, so scripts can use it; --custom on a text field escapes it. A
missing custom field exits 5.

Select an entry by its id, a unique id prefix of at least 8 hex digits, its
exact title, or a unique case-insensitive title. Entries in the trash are not
matched. An ambiguous selector exits 2 and an unknown one exits 5.""",
    ),
    CommandSpec(
        "list",
        (
            _value("--tag"),
            _value("--category"),
            _flag("--favorites"),
        ),
        0,
        "lvault list [--tag TAG] [--category LABEL] [--favorites]",
        "List entries as short ids and titles, sorted by title.",
        """Options:
  --tag TAG             Only entries with this tag
  --category LABEL      Only entries in this category (exact match)
  --favorites           Only favorites (marked with *)

Prompts: vault passphrase.

Entries in the trash are not listed; see lvault trash.""",
    ),
    CommandSpec(
        "search",
        (),
        1,
        "lvault search <QUERY>",
        "Find entries whose title, username, URL, category, or a tag contains the query.",
        """Matching is a case-insensitive substring match. Passwords, notes, and custom
fields are never searched, entries in the trash are skipped, and results
show only short ids and titles.

Prompts: vault passphrase.""",
    ),
    CommandSpec(
        "edit",
        EDIT_OPTIONS,
        1,
        "lvault edit <ID|TITLE> [options]",
        "Change fields of one entry.",
        """Options:
  --title TITLE         New title
  --username NAME       New username
  --url URL             New URL
  --password            Prompt for a new password
  --generate            Generate a new password (with the generator options of add)
  --notes               Prompt for new notes
  --clear-notes         Remove the notes
  --favorite, --no-favorite
                        Set or clear the favorite mark
  --tag TAG             Add a tag; repeat for more
  --remove-tag TAG      Remove a tag; repeat for more
  --clear-tags          Remove all tags before adding
  --category LABEL      Set the category
  --clear-category      Remove the category
  --field-set NAME      Add or replace a custom field and prompt for its value;
                        repeat for more
  --hidden              Make the --field-set fields hidden
  --field-remove NAME   Remove a custom field; repeat for more

Prompts: vault passphrase; new entry password and confirmation (with
--password); notes (with --notes); one value per --field-set, in argument
order.

A changed password moves the previous one to the password history (see lvault
history), which keeps the 20 most recent; if it does not fit in the entry, the
history is emptied and a note is printed. Replaced or removed custom field
values and cleared notes are not kept anywhere. A replaced custom field keeps its
kind unless --hidden makes it hidden; to make a hidden field text, remove it
and set it again. A missing --field-remove name exits 5. An entry that would
exceed 64 KiB exits 2. Entries in the trash cannot be edited.""",
    ),
    CommandSpec(
        "remove",
        (
            _flag("--purge"),
            _flag("--yes"),
        ),
        1,
        "lvault remove <ID|TITLE> [--purge] [--yes]",
        "Move one entry to the trash, or delete it permanently.",
        """Options:
  --purge               Delete the entry permanently instead; also matches
                        entries already in the trash
  --yes                 Do not ask for confirmation (required with --passphrase-stdin)

Prompts: vault passphrase, then a yes/no confirmation on the terminal.

Without --purge the entry keeps all its data in the trash: lvault untrash
restores it and lvault empty-trash deletes it permanently. A purge cannot be
undone.""",
    ),
    CommandSpec(
        "trash",
        (),
        0,
        "lvault trash",
        "List the entries in the trash.",
        """Prints each trashed entry's short id, title, and the Unix time it was trashed.

Prompts: vault passphrase.""",
    ),
    CommandSpec(
        "untrash",
        (),
        1,
        "lvault untrash <ID|TITLE>",
        "Restore one entry from the trash.",
        """Prompts: vault passphrase.

The selector matches only entries in the trash. If a live entry
already has the same title, the command exits 4 and changes nothing.
(lvault restore is a different command: it restores a recovery package.)""",
    ),
    CommandSpec(
        "empty-trash",
        (_flag("--yes"),),
        0,
        "lvault empty-trash [--yes]",
        "Permanently delete every entry in the trash.",
        """Options:
  --yes                 Do not ask for confirmation (required with --passphrase-stdin)

Prompts: vault passphrase, then a yes/no confirmation on the terminal.

All trashed entries are deleted in one write. This cannot be undone.""",
    ),
    CommandSpec(
        "history",
        (
            _flag("--show-passwords"),
            _flag("--clear"),
            _flag("--yes"),
        ),
        1,
        "lvault history <ID|TITLE> [--show-passwords | --clear [--yes]]",
        "Show or clear the former passwords of one entry.",
        """Options:
  --show-passwords      Include the former passwords (escaped, like get
                        --show-password)
  --clear               Delete the password history
  --yes                 Do not ask before clearing (required with
                        --passphrase-stdin)

Prompts: vault passphrase; a yes/no confirmation on the terminal with --clear.

Lists former passwords newest first with the Unix time each was replaced.
Passwords are not shown unless --show-passwords is given.""",
    ),
    CommandSpec(
        "duplicates",
        (),
        0,
        "lvault duplicates",
        "Report entries that reuse a password or duplicate a login.",
        """Prompts: vault passphrase.

Groups entries with the same non-empty password, and entries with the same
username on the same website host. Only short ids and titles are shown, never
passwords. Entries in the trash are not compared.""",
    ),
    CommandSpec(
        "generate",
        GENERATOR_OPTIONS,
        0,
        "lvault generate [--length N] [--no-lowercase] [--no-uppercase] [--no-digits] [--no-symbols]",
        "Print a random password. Needs no vault.",
        """Options:
  --length N            Length, 8-128 (default 24, or the generate.length
                        setting of lvault config)
  --no-lowercase, --no-uppercase, --no-digits, --no-symbols
                        Leave a character class out

Characters come from operating system randomness by rejection sampling, so
there is no modulo bias. Every selected class appears at least once.""",
    ),
    CommandSpec(
        "backup",
        (),
        1,
        "lvault backup <DEST>",
        "Write a consistent copy of the vault and verify it by unlocking it.",
        """Prompts: vault passphrase.

Never replaces an existing file: an existing destination exits 4. The copy
is encrypted exactly like the vault and opens with the same passphrase. If
the written copy cannot be read back, unlocked, and verified, the command
removes the copy it created and exits 1.""",
    ),
    CommandSpec(
        "export",
        (),
        1,
        "lvault export <PACKAGE>",
        "Write an encrypted recovery package of the vault.",
        """Prompts: vault passphrase, new recovery passphrase, confirmation.

The package is age v1 protected by the recovery passphrase (scrypt, work
factor 18). It is written only from a vault that unlocks and verifies, and only
after it decrypts back to the exact vault snapshot. An existing destination
exits 4. Keep the recovery passphrase separately from the vault passphrase:
restoring needs both.""",
    ),
    CommandSpec(
        "verify-package",
        (),
        1,
        "lvault verify-package <PACKAGE>",
        "Check that a recovery package decrypts, unlocks, and verifies.",
        """Prompts: recovery passphrase, vault passphrase.

Writes nothing except a temporary file next to the package that is removed
before the command ends. A wrong passphrase exits 3.""",
    ),
    CommandSpec(
        "restore",
        (KDF_PROFILE,),
        2,
        "lvault restore <PACKAGE> <DEST>",
        "Restore a recovery package into a new vault file.",
        """Prompts: recovery passphrase, vault passphrase.

The restored vault gets a new identity, a new vault key, and a new passphrase
slot, and opens with the same vault passphrase. It never replaces a file: an
existing destination exits 4 before any key derivation. A package is a
point-in-time copy; restoring an older package does not detect that newer data
exists elsewhere.""",
    ),
    CommandSpec(
        "change-password",
        (KDF_PROFILE,),
        0,
        "lvault change-password",
        "Change the vault passphrase.",
        """Prompts: current vault passphrase, new vault passphrase, confirmation.

The vault key and entries are unchanged; only the passphrase slot is
rewrapped under a fresh salt.""",
    ),
    CommandSpec(
        "rotate-key",
        (),
        0,
        "lvault rotate-key",
        "Generate a new vault key and re-encrypt every entry under it.",
        """Prompts: vault passphrase.

The passphrase is unchanged and the key generation advances by one.""",
    ),
    CommandSpec(
        "config",
        (),
        3,
        "lvault config [show | keys | path | get KEY | set KEY VALUE | unset KEY]",
        "Show or change the non-secret settings.",
        r"""Actions:
  show                  Show the resolved settings and their sources (default)
  keys                  List the supported keys
  path                  Print the configuration file path
  get KEY               Print a stored value; exits 5 if the key is not set
  set KEY VALUE         Validate and store a value
  unset KEY             Remove a stored value

Keys:
  vault                 Default vault path (absolute)
  generate.length       Default generated password length, 8-128

The configuration file holds no secrets. It is LVAULT_CONFIG if set
(which must be an absolute path), else:
  Windows  %APPDATA%\LorexisVault\config
  macOS    ~/Library/Application Support/LorexisVault/config
  Linux    $XDG_CONFIG_HOME/lorexisvault/config or ~/.config/lorexisvault/config
set and unset rewrite it atomically; a symbolic link at that path is
replaced by a regular file and its target is left unchanged. A malformed file
is an error that names the line; unset and path still work.

The vault path comes from --vault, then the LVAULT_VAULT environment
variable, then the vault key, then the platform default:
  Windows  %APPDATA%\LorexisVault\vault.lvault
  macOS    ~/Library/Application Support/LorexisVault/vault.lvault
  Linux    $XDG_DATA_HOME/lorexisvault/vault.lvault or
           ~/.local/share/lorexisvault/vault.lvault""",
    ),
    CommandSpec(
        "doctor",
        (),
        0,
        "lvault doctor",
        "Check the vault file without a passphrase.",
        """Checks that the file exists, that no journal or WAL sidecars are present,
the file permissions where the platform allows, and the v1 schema and row
structure. It opens the vault read-only and does not authenticate it.
Exits 1 if a problem is found and 5 if the vault does not exist.""",
    ),
    CommandSpec(
        "completions",
        (),
        1,
        "lvault completions <bash|zsh|fish|powershell>",
        "Print a shell completion script.",
        """Needs no vault. Load the script in the shell's startup file, for example:
  bash        source <(lvault completions bash)
  zsh         lvault completions zsh > "${fpath[1]}/_lvault"
  fish        lvault completions fish > ~/.config/fish/completions/lvault.fish
  powershell  lvault completions powershell | Out-String | Invoke-Expression

The script completes command names, options, and fixed values. It is generated
from the same command table as this help.""",
    ),
    CommandSpec(
        "version", (), 0, "lvault version", "Print the version.", """Same as lvault --version."""
    ),
)

BY_NAME = {spec.name: spec for spec in COMMANDS}

MAIN_HELP = """LorexisVault offline password vault

Usage: lvault [--help | --version]
       lvault <COMMAND> [OPTIONS]
       lvault help <COMMAND>

Commands:
  init             Create a new, empty vault
  unlock           Verify the passphrase and every entry
  lock             Explain that no session is held
  status           Show vault information without a passphrase
  add              Add a credential entry
  get              Show one entry
  list             List entries
  search           Search titles, usernames, URLs, and tags
  edit             Change fields of an entry
  remove           Move an entry to the trash, or delete it
  trash            List entries in the trash
  untrash          Restore an entry from the trash
  empty-trash      Permanently delete the entries in the trash
  history          Show or clear an entry's former passwords
  duplicates       Report reused passwords and duplicate logins
  generate         Print a random password
  backup           Write and verify a copy of the vault
  export           Write an encrypted recovery package
  verify-package   Check that a recovery package restores
  restore          Restore a recovery package into a new vault
  change-password  Change the vault passphrase
  rotate-key       Re-encrypt every entry under a new vault key
  config           Show or change the non-secret settings
  doctor           Check the vault file without a passphrase
  completions      Print a shell completion script
  version          Print the version

Global options:
  --vault PATH          Vault file (default: LVAULT_VAULT, then lvault config, then the platform default)
  --passphrase-stdin    Read secrets from standard input, one line per prompt
  -h, --help            Print help
  -V, --version         Print version

Secrets are never read from arguments. By default each secret is read from a
hidden terminal prompt. With --passphrase-stdin, standard input supplies one
line per prompt, in the order listed, including confirmation lines. A
non-empty line left over after the last prompt exits 2 before anything is
changed or shown. Commands that read no secret (generate, status, config,
doctor, lock, version, completions) exit 2 if --passphrase-stdin is given
with any non-empty line on a non-terminal standard input. A selection,
conflict, or authentication error can exit before the leftover-line check.
With --passphrase-stdin, every command waits until standard input is closed.

Exit codes: 0 ok, 1 runtime or vault error, 2 usage error or invalid input,
3 authentication failure, 4 conflict or already exists, 5 not found.

Exit code 2 also covers an empty or over-1024-byte new passphrase, a
mismatched confirmation, a malformed recovery passphrase, and unread standard
input lines. A wrong passphrase exits 3."""
