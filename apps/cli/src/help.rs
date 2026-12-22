//! Command table and help text.

use crate::args::Opt;
use crate::commands::{
    ADD_OPTIONS, CHANGE_PASSWORD_OPTIONS, EDIT_OPTIONS, GENERATOR_OPTIONS, GET_OPTIONS,
    INIT_OPTIONS, LIST_OPTIONS, REMOVE_OPTIONS, RESTORE_OPTIONS,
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
changed or shown.";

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

pub const COMMANDS: [CommandSpec; 21] = [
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
            "Options:\n  --title TITLE         Title, instead of the positional argument (1-256 characters)\n  --username NAME       Username\n  --url URL             URL\n  --tag TAG             Tag; repeat for more\n  --favorite            Mark as a favorite\n  --notes               Prompt for one line of notes\n  --generate            Generate the password instead of prompting\n  --length N            Generated length, 8-128 (default 24, or the\n                        generate.length setting of lvault config)\n  --no-lowercase, --no-uppercase, --no-digits, --no-symbols\n                        Leave a character class out of the generated password\n\nPrompts: vault passphrase; entry password and confirmation (unless\n--generate; an empty line stores no password); notes (with --notes).\n\nTitles must be unique: an existing title exits 4."
        ),
    },
    CommandSpec {
        name: "get",
        options: &GET_OPTIONS,
        positionals: 1,
        help: command_help!(
            "lvault get <ID|TITLE> [--show-password | --field NAME]",
            "Show one entry. The password is hidden unless requested.",
            "Options:\n  --show-password       Include the password in the output\n  --field NAME          Print only one field: id, title, username, password, url, notes\n\nPrompts: vault passphrase.\n\nSelect an entry by its id, a unique id prefix of at least 8 hex digits, its\nexact title, or a unique case-insensitive title. An ambiguous selector exits\n2 and an unknown one exits 5."
        ),
    },
    CommandSpec {
        name: "list",
        options: &LIST_OPTIONS,
        positionals: 0,
        help: command_help!(
            "lvault list [--tag TAG] [--favorites]",
            "List entries as short ids and titles, sorted by title.",
            "Options:\n  --tag TAG             Only entries with this tag\n  --favorites           Only favorites (marked with *)\n\nPrompts: vault passphrase."
        ),
    },
    CommandSpec {
        name: "search",
        options: &[],
        positionals: 1,
        help: command_help!(
            "lvault search <QUERY>",
            "Find entries whose title, username, URL, or a tag contains the query.",
            "Matching is a case-insensitive substring match. Passwords and notes are\nnever searched, and results show only short ids and titles.\n\nPrompts: vault passphrase."
        ),
    },
    CommandSpec {
        name: "edit",
        options: &EDIT_OPTIONS,
        positionals: 1,
        help: command_help!(
            "lvault edit <ID|TITLE> [options]",
            "Change fields of one entry.",
            "Options:\n  --title TITLE         New title\n  --username NAME       New username\n  --url URL             New URL\n  --password            Prompt for a new password\n  --generate            Generate a new password (with the generator options of add)\n  --notes               Prompt for new notes\n  --clear-notes         Remove the notes\n  --favorite, --no-favorite\n                        Set or clear the favorite mark\n  --tag TAG             Add a tag; repeat for more\n  --remove-tag TAG      Remove a tag; repeat for more\n  --clear-tags          Remove all tags before adding\n\nPrompts: vault passphrase; new entry password and confirmation (with\n--password); notes (with --notes)."
        ),
    },
    CommandSpec {
        name: "remove",
        options: &REMOVE_OPTIONS,
        positionals: 1,
        help: command_help!(
            "lvault remove <ID|TITLE> [--yes]",
            "Remove one entry.",
            "Options:\n  --yes                 Do not ask for confirmation (required with --passphrase-stdin)\n\nPrompts: vault passphrase, then a yes/no confirmation on the terminal."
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
            "Actions:\n  show                  Show the resolved settings and their sources (default)\n  keys                  List the supported keys\n  path                  Print the configuration file path\n  get KEY               Print a stored value; exits 5 if the key is not set\n  set KEY VALUE         Validate and store a value\n  unset KEY             Remove a stored value\n\nKeys:\n  vault                 Default vault path (absolute)\n  generate.length       Default generated password length, 8-128\n\nThe configuration file holds no secrets. It is LVAULT_CONFIG if set, else:\n  Windows  %APPDATA%\\LorexisVault\\config\n  macOS    ~/Library/Application Support/LorexisVault/config\n  Linux    $XDG_CONFIG_HOME/lorexisvault/config or ~/.config/lorexisvault/config\nset and unset rewrite it atomically. A malformed file is an error that names\nthe line; unset and path still work.\n\nThe vault path comes from --vault, then the LVAULT_VAULT environment\nvariable, then the vault key, then the platform default:\n  Windows  %APPDATA%\\LorexisVault\\vault.lvault\n  macOS    ~/Library/Application Support/LorexisVault/vault.lvault\n  Linux    $XDG_DATA_HOME/lorexisvault/vault.lvault or\n           ~/.local/share/lorexisvault/vault.lvault"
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
  remove           Remove an entry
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
