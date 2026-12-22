//! Command table and help text.

use crate::args::Opt;
use crate::commands::{
    ADD_OPTIONS, CHANGE_PASSWORD_OPTIONS, EDIT_OPTIONS, EMPTY_TRASH_OPTIONS, GENERATOR_OPTIONS,
    GET_OPTIONS, HISTORY_OPTIONS, INIT_OPTIONS, LIST_OPTIONS, REMOVE_OPTIONS, RESTORE_OPTIONS,
};

pub struct CommandSpec {
    pub name: &'static str,
    pub options: &'static [Opt],
    pub positionals: usize,
    pub help: &'static str,
}

const SECRET_INPUT: &str =
    "Secrets are never read from arguments. By default each secret is read from a\n\
hidden terminal prompt. With --passphrase-stdin, standard input supplies one\n\
line per prompt, in the order listed, including confirmation lines. A
non-empty line left over after the last prompt exits 2 before anything is
changed or shown. Commands that read no secret (generate, status, config,
doctor, lock, version, completions) exit 2 if --passphrase-stdin is given
with any non-empty line on a non-terminal standard input. A selection,
conflict, or authentication error can exit before the leftover-line check.
With --passphrase-stdin, every command waits until standard input is closed.";

macro_rules! command_help {
    ($usage:expr, $about:expr, $body:expr) => {
        concat!(
            $about,
            "\n\nUsage: ",
            $usage,
            "\n\n",
            $body,
            "\n\nGlobal options:\n  --vault PATH          Vault file (default: LVAULT_VAULT, then lvault config, then the platform default)\n  --passphrase-stdin    Read secrets from standard input, one line per prompt\n  -h, --help            Print this help\n\nExit codes: 0 ok, 1 runtime or vault error, 2 usage error or invalid input,\n3 authentication failure, 4 conflict or already exists, 5 not found.\n\nExit code 2 also covers an empty or over-1024-byte new passphrase, a\nmismatched confirmation, a malformed recovery passphrase, and unread standard\ninput lines. A wrong passphrase exits 3."
        )
    };
}

pub const COMMANDS: [CommandSpec; 26] = [
    CommandSpec {
        name: "init",
        options: &INIT_OPTIONS,
        positionals: 0,
        help: command_help!(
            "lvault init [--vault PATH]",
            "Create a new, empty vault.",
            "Prompts: new vault passphrase, confirmation.\n\nCreates the parent directory if needed. Fails with exit code 4 if the vault\nfile or its journal already exists. New vaults use Argon2id with 256 MiB,\nthree passes, and four lanes."
        ),
    },
    CommandSpec {
        name: "unlock",
        options: &[],
        positionals: 0,
        help: command_help!(
            "lvault unlock",
            "Verify the passphrase and every entry, then report the entry count.",
            "Prompts: vault passphrase.\n\nlvault has no background agent or session. Each command that reads or\nchanges entries asks for the passphrase and authenticates on its own, and\nits keys are wiped when it exits."
        ),
    },
    CommandSpec {
        name: "lock",
        options: &[],
        positionals: 0,
        help: command_help!(
            "lvault lock",
            "Explain that no session is held. Always succeeds.",
            "lvault keeps no unlocked session, so there is nothing to lock."
        ),
    },
    CommandSpec {
        name: "status",
        options: &[],
        positionals: 0,
        help: command_help!(
            "lvault status",
            "Show the vault path, format version, key generation, and record count.",
            "Needs no passphrase. The generation and record count are read from public\nrows and are not authenticated. Exits 5 if the vault does not exist."
        ),
    },
    CommandSpec {
        name: "add",
        options: &ADD_OPTIONS,
        positionals: 1,
        help: command_help!(
            "lvault add <TITLE> [options]",
            "Add a credential entry.",
            "Options:\n  --title TITLE         Title, instead of the positional argument (1-256 characters)\n  --username NAME       Username\n  --url URL             URL\n  --tag TAG             Tag; repeat for more\n  --category LABEL      Category (one per entry, up to 64 bytes)\n  --favorite            Mark as a favorite\n  --notes               Prompt for one line of notes\n  --field-set NAME      Add a custom field and prompt for its value; repeat for more\n  --hidden              Make the --field-set fields hidden\n  --generate            Generate the password instead of prompting\n  --length N            Generated length, 8-128 (default 24, or the\n                        generate.length setting of lvault config)\n  --no-lowercase, --no-uppercase, --no-digits, --no-symbols\n                        Leave a character class out of the generated password\n\nPrompts: vault passphrase; entry password and confirmation (unless\n--generate; an empty line stores no password); notes (with --notes); one\nvalue per --field-set, in argument order.\n\nCustom field values are read like secrets, never from arguments. Text fields\nare shown by get; hidden fields are shown only on request. An entry holds at\nmost 32 custom fields and 64 KiB in total; a larger entry exits 2.\n\nTitles must be unique across live and trashed entries: an existing title\nexits 4."
        ),
    },
    CommandSpec {
        name: "get",
        options: &GET_OPTIONS,
        positionals: 1,
        help: command_help!(
            "lvault get <ID|TITLE> [--show-password | --field NAME | --custom NAME]",
            "Show one entry. The password is hidden unless requested.",
            "Options:\n  --show-password       Include the password and hidden custom fields\n  --field NAME          Print only one field: id, title, username, password, url,\n                        notes, category\n  --custom NAME         Print only the value of one custom field\n\nPrompts: vault passphrase.\n\nStored values are printed with control and invisible format characters\nescaped. --field password and --custom on a hidden field print the value\nexactly, so scripts can use it; --custom on a text field escapes it. A\nmissing custom field exits 5.\n\nSelect an entry by its id, a unique id prefix of at least 8 hex digits, its\nexact title, or a unique case-insensitive title. Entries in the trash are not\nmatched. An ambiguous selector exits 2 and an unknown one exits 5."
        ),
    },
    CommandSpec {
        name: "list",
        options: &LIST_OPTIONS,
        positionals: 0,
        help: command_help!(
            "lvault list [--tag TAG] [--category LABEL] [--favorites]",
            "List entries as short ids and titles, sorted by title.",
            "Options:\n  --tag TAG             Only entries with this tag\n  --category LABEL      Only entries in this category (exact match)\n  --favorites           Only favorites (marked with *)\n\nPrompts: vault passphrase.\n\nEntries in the trash are not listed; see lvault trash."
        ),
    },
    CommandSpec {
        name: "search",
        options: &[],
        positionals: 1,
        help: command_help!(
            "lvault search <QUERY>",
            "Find entries whose title, username, URL, category, or a tag contains the query.",
            "Matching is a case-insensitive substring match. Passwords, notes, and custom\nfields are never searched, entries in the trash are skipped, and results\nshow only short ids and titles.\n\nPrompts: vault passphrase."
        ),
    },
    CommandSpec {
        name: "edit",
        options: &EDIT_OPTIONS,
        positionals: 1,
        help: command_help!(
            "lvault edit <ID|TITLE> [options]",
            "Change fields of one entry.",
            "Options:\n  --title TITLE         New title\n  --username NAME       New username\n  --url URL             New URL\n  --password            Prompt for a new password\n  --generate            Generate a new password (with the generator options of add)\n  --notes               Prompt for new notes\n  --clear-notes         Remove the notes\n  --favorite, --no-favorite\n                        Set or clear the favorite mark\n  --tag TAG             Add a tag; repeat for more\n  --remove-tag TAG      Remove a tag; repeat for more\n  --clear-tags          Remove all tags before adding\n  --category LABEL      Set the category\n  --clear-category      Remove the category\n  --field-set NAME      Add or replace a custom field and prompt for its value;\n                        repeat for more\n  --hidden              Make the --field-set fields hidden\n  --field-remove NAME   Remove a custom field; repeat for more\n\nPrompts: vault passphrase; new entry password and confirmation (with\n--password); notes (with --notes); one value per --field-set, in argument\norder.\n\nA changed password moves the previous one to the password history (see lvault\nhistory), which keeps the 20 most recent; if it does not fit in the entry, the\nhistory is emptied and a note is printed. Replaced or removed custom field\nvalues and cleared notes are not kept anywhere. A replaced custom field keeps its\nkind unless --hidden makes it hidden; to make a hidden field text, remove it\nand set it again. A missing --field-remove name exits 5. An entry that would\nexceed 64 KiB exits 2. Entries in the trash cannot be edited."
        ),
    },
    CommandSpec {
        name: "remove",
        options: &REMOVE_OPTIONS,
        positionals: 1,
        help: command_help!(
            "lvault remove <ID|TITLE> [--purge] [--yes]",
            "Move one entry to the trash, or delete it permanently.",
            "Options:\n  --purge               Delete the entry permanently instead; also matches\n                        entries already in the trash\n  --yes                 Do not ask for confirmation (required with --passphrase-stdin)\n\nPrompts: vault passphrase, then a yes/no confirmation on the terminal.\n\nWithout --purge the entry keeps all its data in the trash: lvault untrash\nrestores it and lvault empty-trash deletes it permanently. A purge cannot be\nundone."
        ),
    },
    CommandSpec {
        name: "trash",
        options: &[],
        positionals: 0,
        help: command_help!(
            "lvault trash",
            "List the entries in the trash.",
            "Prints each trashed entry's short id, title, and the Unix time it was trashed.\n\nPrompts: vault passphrase."
        ),
    },
    CommandSpec {
        name: "untrash",
        options: &[],
        positionals: 1,
        help: command_help!(
            "lvault untrash <ID|TITLE>",
            "Restore one entry from the trash.",
            "Prompts: vault passphrase.\n\nThe selector matches only entries in the trash. If a live entry\nalready has the same title, the command exits 4 and changes nothing.\n(lvault restore is a different command: it restores a recovery package.)"
        ),
    },
    CommandSpec {
        name: "empty-trash",
        options: &EMPTY_TRASH_OPTIONS,
        positionals: 0,
        help: command_help!(
            "lvault empty-trash [--yes]",
            "Permanently delete every entry in the trash.",
            "Options:\n  --yes                 Do not ask for confirmation (required with --passphrase-stdin)\n\nPrompts: vault passphrase, then a yes/no confirmation on the terminal.\n\nAll trashed entries are deleted in one write. This cannot be undone."
        ),
    },
    CommandSpec {
        name: "history",
        options: &HISTORY_OPTIONS,
        positionals: 1,
        help: command_help!(
            "lvault history <ID|TITLE> [--show-passwords | --clear [--yes]]",
            "Show or clear the former passwords of one entry.",
            "Options:\n  --show-passwords      Include the former passwords (escaped, like get\n                        --show-password)\n  --clear               Delete the password history\n  --yes                 Do not ask before clearing (required with\n                        --passphrase-stdin)\n\nPrompts: vault passphrase; a yes/no confirmation on the terminal with --clear.\n\nLists former passwords newest first with the Unix time each was replaced.\nPasswords are not shown unless --show-passwords is given."
        ),
    },
    CommandSpec {
        name: "duplicates",
        options: &[],
        positionals: 0,
        help: command_help!(
            "lvault duplicates",
            "Report entries that reuse a password or duplicate a login.",
            "Prompts: vault passphrase.\n\nGroups entries with the same non-empty password, and entries with the same\nusername on the same website host. Only short ids and titles are shown, never\npasswords. Entries in the trash are not compared."
        ),
    },
    CommandSpec {
        name: "generate",
        options: &GENERATOR_OPTIONS,
        positionals: 0,
        help: command_help!(
            "lvault generate [--length N] [--no-lowercase] [--no-uppercase] [--no-digits] [--no-symbols]",
            "Print a random password. Needs no vault.",
            "Options:\n  --length N            Length, 8-128 (default 24, or the generate.length\n                        setting of lvault config)\n  --no-lowercase, --no-uppercase, --no-digits, --no-symbols\n                        Leave a character class out\n\nCharacters come from operating system randomness by rejection sampling, so\nthere is no modulo bias. Every selected class appears at least once."
        ),
    },
    CommandSpec {
        name: "backup",
        options: &[],
        positionals: 1,
        help: command_help!(
            "lvault backup <DEST>",
            "Write a consistent copy of the vault and verify it by unlocking it.",
            "Prompts: vault passphrase.\n\nNever replaces an existing file: an existing destination exits 4. The copy\nis encrypted exactly like the vault and opens with the same passphrase. If\nthe written copy cannot be read back, unlocked, and verified, the command\nremoves the copy it created and exits 1."
        ),
    },
    CommandSpec {
        name: "export",
        options: &[],
        positionals: 1,
        help: command_help!(
            "lvault export <PACKAGE>",
            "Write an encrypted recovery package of the vault.",
            "Prompts: vault passphrase, new recovery passphrase, confirmation.\n\nThe package is age v1 protected by the recovery passphrase (scrypt, work\nfactor 18). It is written only from a vault that unlocks and verifies, and only\nafter it decrypts back to the exact vault snapshot. An existing destination\nexits 4. Keep the recovery passphrase separately from the vault passphrase:\nrestoring needs both."
        ),
    },
    CommandSpec {
        name: "verify-package",
        options: &[],
        positionals: 1,
        help: command_help!(
            "lvault verify-package <PACKAGE>",
            "Check that a recovery package decrypts, unlocks, and verifies.",
            "Prompts: recovery passphrase, vault passphrase.\n\nWrites nothing except a temporary file next to the package that is removed\nbefore the command ends. A wrong passphrase exits 3."
        ),
    },
    CommandSpec {
        name: "restore",
        options: &RESTORE_OPTIONS,
        positionals: 2,
        help: command_help!(
            "lvault restore <PACKAGE> <DEST>",
            "Restore a recovery package into a new vault file.",
            "Prompts: recovery passphrase, vault passphrase.\n\nThe restored vault gets a new identity, a new vault key, and a new passphrase\nslot, and opens with the same vault passphrase. It never replaces a file: an\nexisting destination exits 4 before any key derivation. A package is a\npoint-in-time copy; restoring an older package does not detect that newer data\nexists elsewhere."
        ),
    },
    CommandSpec {
        name: "change-password",
        options: &CHANGE_PASSWORD_OPTIONS,
        positionals: 0,
        help: command_help!(
            "lvault change-password",
            "Change the vault passphrase.",
            "Prompts: current vault passphrase, new vault passphrase, confirmation.\n\nThe vault key and entries are unchanged; only the passphrase slot is\nrewrapped under a fresh salt."
        ),
    },
    CommandSpec {
        name: "rotate-key",
        options: &[],
        positionals: 0,
        help: command_help!(
            "lvault rotate-key",
            "Generate a new vault key and re-encrypt every entry under it.",
            "Prompts: vault passphrase.\n\nThe passphrase is unchanged and the key generation advances by one."
        ),
    },
    CommandSpec {
        name: "config",
        options: &[],
        positionals: 3,
        help: command_help!(
            "lvault config [show | keys | path | get KEY | set KEY VALUE | unset KEY]",
            "Show or change the non-secret settings.",
            "Actions:\n  show                  Show the resolved settings and their sources (default)\n  keys                  List the supported keys\n  path                  Print the configuration file path\n  get KEY               Print a stored value; exits 5 if the key is not set\n  set KEY VALUE         Validate and store a value\n  unset KEY             Remove a stored value\n\nKeys:\n  vault                 Default vault path (absolute)\n  generate.length       Default generated password length, 8-128\n\nThe configuration file holds no secrets. It is LVAULT_CONFIG if set\n(which must be an absolute path), else:\n  Windows  %APPDATA%\\LorexisVault\\config\n  macOS    ~/Library/Application Support/LorexisVault/config\n  Linux    $XDG_CONFIG_HOME/lorexisvault/config or ~/.config/lorexisvault/config\nset and unset rewrite it atomically; a symbolic link at that path is\nreplaced by a regular file and its target is left unchanged. A malformed file\nis an error that names the line; unset and path still work.\n\nThe vault path comes from --vault, then the LVAULT_VAULT environment\nvariable, then the vault key, then the platform default:\n  Windows  %APPDATA%\\LorexisVault\\vault.lvault\n  macOS    ~/Library/Application Support/LorexisVault/vault.lvault\n  Linux    $XDG_DATA_HOME/lorexisvault/vault.lvault or\n           ~/.local/share/lorexisvault/vault.lvault"
        ),
    },
    CommandSpec {
        name: "doctor",
        options: &[],
        positionals: 0,
        help: command_help!(
            "lvault doctor",
            "Check the vault file without a passphrase.",
            "Checks that the file exists, that no journal or WAL sidecars are present,\nthe file permissions where the platform allows, and the v1 schema and row\nstructure. It opens the vault read-only and does not authenticate it.\nExits 1 if a problem is found and 5 if the vault does not exist."
        ),
    },
    CommandSpec {
        name: "completions",
        options: &[],
        positionals: 1,
        help: command_help!(
            "lvault completions <bash|zsh|fish|powershell>",
            "Print a shell completion script.",
            "Needs no vault. Load the script in the shell's startup file, for example:\n  bash        source <(lvault completions bash)\n  zsh         lvault completions zsh > \"${fpath[1]}/_lvault\"\n  fish        lvault completions fish > ~/.config/fish/completions/lvault.fish\n  powershell  lvault completions powershell | Out-String | Invoke-Expression\n\nThe script completes command names, options, and fixed values. It is generated\nfrom the same command table as this help."
        ),
    },
    CommandSpec {
        name: "version",
        options: &[],
        positionals: 0,
        help: command_help!(
            "lvault version",
            "Print the version.",
            "Same as lvault --version."
        ),
    },
];

pub fn command(name: &str) -> Option<&'static CommandSpec> {
    COMMANDS.iter().find(|spec| spec.name == name)
}

const MAIN_HELP: &str = "LorexisVault offline password vault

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
  -V, --version         Print version";

const EXIT_CODES: &str =
    "Exit codes: 0 ok, 1 runtime or vault error, 2 usage error or invalid input,
3 authentication failure, 4 conflict or already exists, 5 not found.

Exit code 2 also covers an empty or over-1024-byte new passphrase, a
mismatched confirmation, a malformed recovery passphrase, and unread standard
input lines. A wrong passphrase exits 3.";

pub fn print_main_help() {
    println!("{MAIN_HELP}\n\n{SECRET_INPUT}\n\n{EXIT_CODES}");
}
