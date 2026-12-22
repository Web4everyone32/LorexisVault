//! Command implementations. Each command that needs vault contents asks for
//! the passphrase and authenticates on its own; no session outlives a command.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use vault_core::{
    CustomFieldKind, Entry, KdfProfile, PasswordChange, Staged, UnlockedVault, duplicate_groups,
};
use vault_format::v1::{FORMAT_VERSION, RecordId, VaultSnapshot};
use vault_storage::VaultStore;
use zeroize::Zeroizing;

use crate::args::{Opt, Parsed, flag, parse, repeated, value};
use crate::completions;
use crate::config;
use crate::error::{CONFLICT, CliError, OK, USAGE};
use crate::generate::{self, Classes, DEFAULT_LENGTH};
use crate::help;
use crate::paths::{self, Source};
use crate::prompt::Prompter;
use crate::text::{display, display_lines, path_text};

/// Options for the global flags given before the command name.
pub struct Globals {
    pub vault: Option<OsString>,
    pub passphrase_stdin: bool,
}

/// Run one command and return its exit code.
pub fn run(command: &str, args: &[OsString], globals: Globals) -> Result<u8, CliError> {
    let spec = help::command(command).ok_or_else(CliError::unsupported)?;
    let parsed = parse(args, spec.options, spec.positionals)?;
    if parsed.has("--help") {
        if args.len() != 1 {
            return Err(CliError::usage("--help takes no other arguments"));
        }
        println!("{}", spec.help);
        return Ok(OK);
    }
    let mut ctx = Context::new(&parsed, globals);
    if NO_PROMPT_COMMANDS.contains(&spec.name) {
        // These commands read no secret, so a line on standard input with
        // --passphrase-stdin is a mistake; refuse it before any effect.
        ctx.prompter.ensure_no_input()?;
    }
    match spec.name {
        "init" => init(&mut ctx, &parsed),
        "unlock" => unlock(&mut ctx),
        "lock" => lock(),
        "status" => status(&ctx),
        "add" => add(&mut ctx, &parsed),
        "get" => get(&mut ctx, &parsed),
        "list" => list(&mut ctx, &parsed),
        "search" => search(&mut ctx, &parsed),
        "edit" => edit(&mut ctx, &parsed),
        "remove" => remove(&mut ctx, &parsed),
        "trash" => trash_list(&mut ctx),
        "untrash" => untrash(&mut ctx, &parsed),
        "empty-trash" => empty_trash(&mut ctx, &parsed),
        "history" => history(&mut ctx, &parsed),
        "duplicates" => duplicates(&mut ctx),
        "generate" => generate_command(&parsed),
        "backup" => backup(&mut ctx, &parsed),
        "export" => export(&mut ctx, &parsed),
        "verify-package" => verify_package_command(&mut ctx, &parsed),
        "restore" => restore(&mut ctx, &parsed),
        "change-password" => change_password(&mut ctx, &parsed),
        "rotate-key" => rotate_key(&mut ctx),
        "config" => config_command(&ctx, &parsed),
        "doctor" => doctor(&ctx),
        "completions" => completions_command(&parsed),
        "version" => {
            println!("lvault {}", env!("CARGO_PKG_VERSION"));
            Ok(OK)
        }
        _ => Err(CliError::unsupported()),
    }
}

/// Commands that never prompt for a secret.
pub const NO_PROMPT_COMMANDS: [&str; 7] = [
    "generate",
    "status",
    "config",
    "doctor",
    "lock",
    "version",
    "completions",
];

/// Generator options shared by `add`, `edit`, and `generate`.
pub const GENERATOR_OPTIONS: [Opt; 5] = [
    value("--length"),
    flag("--no-lowercase"),
    flag("--no-uppercase"),
    flag("--no-digits"),
    flag("--no-symbols"),
];

pub const INIT_OPTIONS: [Opt; 1] = [value("--kdf-profile")];
pub const ADD_OPTIONS: [Opt; 15] = [
    value("--title"),
    value("--username"),
    value("--url"),
    repeated("--tag"),
    value("--category"),
    flag("--favorite"),
    flag("--notes"),
    repeated("--field-set"),
    flag("--hidden"),
    flag("--generate"),
    GENERATOR_OPTIONS[0],
    GENERATOR_OPTIONS[1],
    GENERATOR_OPTIONS[2],
    GENERATOR_OPTIONS[3],
    GENERATOR_OPTIONS[4],
];
pub const GET_OPTIONS: [Opt; 3] = [flag("--show-password"), value("--field"), value("--custom")];
pub const LIST_OPTIONS: [Opt; 3] = [value("--tag"), value("--category"), flag("--favorites")];
pub const EDIT_OPTIONS: [Opt; 22] = [
    value("--title"),
    value("--username"),
    value("--url"),
    flag("--password"),
    flag("--generate"),
    flag("--notes"),
    flag("--clear-notes"),
    flag("--favorite"),
    flag("--no-favorite"),
    repeated("--tag"),
    repeated("--remove-tag"),
    flag("--clear-tags"),
    value("--category"),
    flag("--clear-category"),
    repeated("--field-set"),
    flag("--hidden"),
    repeated("--field-remove"),
    GENERATOR_OPTIONS[0],
    GENERATOR_OPTIONS[1],
    GENERATOR_OPTIONS[2],
    GENERATOR_OPTIONS[3],
    GENERATOR_OPTIONS[4],
];
pub const REMOVE_OPTIONS: [Opt; 2] = [flag("--purge"), flag("--yes")];
pub const HISTORY_OPTIONS: [Opt; 3] = [flag("--show-passwords"), flag("--clear"), flag("--yes")];
pub const EMPTY_TRASH_OPTIONS: [Opt; 1] = [flag("--yes")];
pub const CHANGE_PASSWORD_OPTIONS: [Opt; 1] = [value("--kdf-profile")];
pub const RESTORE_OPTIONS: [Opt; 1] = [value("--kdf-profile")];

struct Context {
    vault_flag: Option<OsString>,
    prompter: Prompter,
}

impl Context {
    fn new(parsed: &Parsed, globals: Globals) -> Self {
        let vault_flag = parsed
            .os_value("--vault")
            .map(OsString::from)
            .or(globals.vault);
        let stdin = globals.passphrase_stdin || parsed.has("--passphrase-stdin");
        Self {
            vault_flag,
            prompter: Prompter::new(stdin),
        }
    }

    fn vault_path(&self) -> Result<(PathBuf, Source), CliError> {
        paths::resolve(self.vault_flag.as_deref())
    }

    /// Open the configured vault and load its rows. A missing file exits 5.
    fn open(&self) -> Result<Opened, CliError> {
        let (path, _) = self.vault_path()?;
        if !path.exists() {
            return Err(CliError::not_found(
                "no vault at the configured path; run lvault init to create one",
            ));
        }
        let store = VaultStore::open(&path)?;
        let snapshot = store.load()?;
        Ok(Opened { store, snapshot })
    }

    fn passphrase(&mut self) -> Result<Zeroizing<String>, CliError> {
        self.prompter
            .secret("Vault passphrase: ", "vault passphrase")
    }

    /// Open, ask for the passphrase, and authenticate.
    fn unlock(&mut self) -> Result<Unlocked, CliError> {
        self.prompter.ensure_available()?;
        let opened = self.open()?;
        let passphrase = self.passphrase()?;
        let session = UnlockedVault::unlock(&opened.snapshot, passphrase.as_bytes())?;
        Ok(Unlocked {
            opened,
            session,
            passphrase,
        })
    }
}

struct Opened {
    store: VaultStore,
    snapshot: VaultSnapshot,
}

struct Unlocked {
    opened: Opened,
    session: UnlockedVault,
    passphrase: Zeroizing<String>,
}

impl Unlocked {
    /// Decrypt and decode every entry, sorted by title and then identifier.
    fn entries(&self) -> Result<Vec<(RecordId, Entry)>, CliError> {
        decode_entries(&self.session, &self.opened.snapshot)
    }

    /// Encode `entry`, replace the record `id` with it, and commit.
    fn put(&mut self, id: &RecordId, entry: &Entry) -> Result<(), CliError> {
        let encoded = entry.encode()?;
        let staged = self
            .session
            .put_record(&self.opened.snapshot, id, &encoded)?;
        self.commit(&staged.snapshot)
    }

    /// Commit a staged snapshot against the snapshot this command loaded.
    fn commit(&mut self, next: &VaultSnapshot) -> Result<(), CliError> {
        self.opened.store.commit(&self.opened.snapshot, next)?;
        Ok(())
    }
}

fn decode_entries(
    session: &UnlockedVault,
    snapshot: &VaultSnapshot,
) -> Result<Vec<(RecordId, Entry)>, CliError> {
    let mut entries = Vec::new();
    for id in session.record_ids() {
        let contents = session.read_record(snapshot, id)?;
        // A stored entry that fails to decode is damaged data, not a usage
        // mistake: report it as a runtime error that names the record.
        let entry = Entry::decode(contents.expose_secret()).map_err(|_| {
            CliError::runtime(format!("stored entry {} could not be decoded", hex(id)))
        })?;
        entries.push((*id, entry));
    }
    entries.sort_by(|(a_id, a), (b_id, b)| {
        a.title()
            .to_lowercase()
            .cmp(&b.title().to_lowercase())
            .then_with(|| a.title().cmp(b.title()))
            .then_with(|| a_id.cmp(b_id))
    });
    Ok(entries)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn hex(id: &RecordId) -> String {
    id.as_bytes()
        .iter()
        .fold(String::with_capacity(32), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

fn short_id(id: &RecordId) -> String {
    hex(id)[..8].to_owned()
}

fn kdf_profile(parsed: &Parsed) -> Result<KdfProfile, CliError> {
    match parsed.str_value("--kdf-profile")? {
        None | Some("default") => Ok(KdfProfile::V1_DEFAULT),
        Some("minimum") => {
            eprintln!(
                "warning: --kdf-profile minimum is for automated tests only and weakens passphrase protection"
            );
            Ok(KdfProfile::V1_MINIMUM)
        }
        Some(_) => Err(CliError::usage("--kdf-profile must be default or minimum")),
    }
}

/// Reject an empty or over-long new passphrase as invalid input (exit 2).
fn check_new_passphrase(passphrase: &str) -> Result<(), CliError> {
    if passphrase.is_empty() || passphrase.len() > 1024 {
        return Err(CliError::new(
            USAGE,
            "the new passphrase must be 1 to 1024 bytes; nothing was changed",
        ));
    }
    Ok(())
}

fn new_passphrase(prompter: &mut Prompter) -> Result<Zeroizing<String>, CliError> {
    let passphrase = prompter.new_secret(
        "New vault passphrase: ",
        "Confirm new vault passphrase: ",
        "new vault passphrase",
    )?;
    check_new_passphrase(&passphrase)?;
    Ok(passphrase)
}

fn refuse_existing(path: &Path) -> Result<(), CliError> {
    if vault_storage::has_reserved_suffix(path) {
        return Err(vault_storage::StorageError::ReservedName.into());
    }
    let mut journal = path.as_os_str().to_owned();
    journal.push("-journal");
    if path.exists() || Path::new(&journal).exists() {
        return Err(CliError::conflict(
            "a file already exists at the destination",
        ));
    }
    Ok(())
}

fn init(ctx: &mut Context, parsed: &Parsed) -> Result<u8, CliError> {
    let profile = kdf_profile(parsed)?;
    let (path, _) = ctx.vault_path()?;
    refuse_existing(&path)?;
    ctx.prompter.ensure_available()?;
    let passphrase = new_passphrase(&mut ctx.prompter)?;
    ctx.prompter.ensure_consumed()?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).map_err(|error| {
            CliError::runtime(format!(
                "could not create the vault directory: {}",
                error.kind()
            ))
        })?;
    }
    let staged = UnlockedVault::create(passphrase.as_bytes(), profile)?;
    VaultStore::create(&path, &staged.snapshot)?;
    println!("Created an empty vault at {}", path_text(&path));
    Ok(OK)
}

fn unlock(ctx: &mut Context) -> Result<u8, CliError> {
    let unlocked = ctx.unlock()?;
    ctx.prompter.ensure_consumed()?;
    let entries = unlocked.entries()?;
    println!("Unlocked the vault and verified {} entries.", entries.len());
    println!(
        "lvault keeps no session: each command asks for the passphrase, authenticates on its own, and wipes its keys on exit."
    );
    Ok(OK)
}

fn lock() -> Result<u8, CliError> {
    println!(
        "lvault holds no unlocked session, so there is nothing to lock. Each command authenticates on its own and wipes its keys on exit."
    );
    Ok(OK)
}

fn status(ctx: &Context) -> Result<u8, CliError> {
    let (path, _) = ctx.vault_path()?;
    println!("vault: {}", path_text(&path));
    if !path.exists() {
        println!("exists: no");
        return Err(CliError::not_found("no vault at the configured path"));
    }
    let opened = ctx.open()?;
    println!("exists: yes");
    println!("format version: {FORMAT_VERSION}");
    println!(
        "key generation: {} (from the public header; not authenticated)",
        opened.snapshot.header.active_generation
    );
    println!(
        "records: {} (stored row count; not authenticated)",
        opened.snapshot.records.len()
    );
    Ok(OK)
}

fn generator_classes(parsed: &Parsed) -> Classes {
    Classes {
        lowercase: !parsed.has("--no-lowercase"),
        uppercase: !parsed.has("--no-uppercase"),
        digits: !parsed.has("--no-digits"),
        symbols: !parsed.has("--no-symbols"),
    }
}

/// The `--length` option, else the `generate.length` setting, else 24.
fn generator_length(parsed: &Parsed) -> Result<usize, CliError> {
    match parsed.str_value("--length")? {
        None => Ok(config::load()?.generate_length.unwrap_or(DEFAULT_LENGTH)),
        Some(text) => text
            .parse::<usize>()
            .ok()
            .filter(|length| (generate::MIN_LENGTH..=generate::MAX_LENGTH).contains(length))
            .ok_or_else(|| {
                CliError::usage(format!(
                    "--length must be {} to {}",
                    generate::MIN_LENGTH,
                    generate::MAX_LENGTH
                ))
            }),
    }
}

fn uses_generator_options(parsed: &Parsed) -> bool {
    GENERATOR_OPTIONS
        .iter()
        .any(|option| parsed.has(option.name))
}

fn generate_command(parsed: &Parsed) -> Result<u8, CliError> {
    let password = generate::generate(generator_length(parsed)?, generator_classes(parsed))?;
    println!("{}", *password);
    Ok(OK)
}

/// Read a new entry password, or generate one.
fn entry_password(prompter: &mut Prompter, parsed: &Parsed) -> Result<Zeroizing<String>, CliError> {
    if parsed.has("--generate") {
        return generate::generate(generator_length(parsed)?, generator_classes(parsed));
    }
    prompter.new_secret(
        "Entry password (empty for none): ",
        "Confirm entry password: ",
        "entry password",
    )
}

fn entry_notes(prompter: &mut Prompter) -> Result<Zeroizing<String>, CliError> {
    prompter.secret("Entry notes (one line): ", "entry notes")
}

/// Validate the custom field options before any secret is read: every name is
/// valid, no name is set twice, no name is both set and removed, and
/// `--hidden` comes with `--field-set`.
fn custom_field_names(parsed: &Parsed) -> Result<(Vec<&str>, Vec<&str>), CliError> {
    let set = parsed.str_values("--field-set")?;
    let removed = parsed.str_values("--field-remove")?;
    if parsed.has("--hidden") && set.is_empty() {
        return Err(CliError::usage("--hidden needs --field-set"));
    }
    let mut probe = Entry::new("probe", 0)?;
    for (index, name) in set.iter().enumerate() {
        // `--field-set pin=1234` would store the value as a visible name.
        if name.contains('=') {
            return Err(CliError::new(
                USAGE,
                "--field-set takes only a name, without =; the value is prompted for. A value given as an argument may remain in shell history",
            ));
        }
        probe.set_custom_field(name, Zeroizing::new(String::new()), CustomFieldKind::Text)?;
        if set[..index].contains(name) {
            return Err(CliError::usage(
                "a custom field name is given more than once",
            ));
        }
        if removed.contains(name) {
            return Err(CliError::usage(
                "a custom field cannot be set and removed in one command",
            ));
        }
    }
    Ok((set, removed))
}

/// Read each custom field value from its own prompt or standard input line,
/// in argument order. A new field is text unless `--hidden` is given; an
/// existing field keeps its kind unless `--hidden` makes it hidden.
fn read_custom_fields(
    prompter: &mut Prompter,
    entry: &mut Entry,
    names: &[&str],
    hidden: bool,
) -> Result<(), CliError> {
    for name in names {
        let value = prompter.secret(
            &format!("Value for custom field {}: ", display(name)),
            "custom field value",
        )?;
        let kind = if hidden {
            CustomFieldKind::Hidden
        } else {
            entry
                .custom_field(name)
                .map_or(CustomFieldKind::Text, |field| field.kind())
        };
        entry.set_custom_field(name, value, kind)?;
    }
    Ok(())
}

fn title_conflict() -> CliError {
    CliError::conflict(
        "an entry with this title already exists (titles are unique across the trash too; see lvault trash)",
    )
}

fn add(ctx: &mut Context, parsed: &Parsed) -> Result<u8, CliError> {
    let title = match (
        parsed.str_value("--title")?,
        parsed.positional_str(0, "title")?,
    ) {
        (Some(_), Some(_)) => return Err(CliError::usage("give the title once")),
        (Some(title), None) | (None, Some(title)) => title,
        (None, None) => return Err(CliError::usage("add needs a title")),
    };
    if uses_generator_options(parsed) && !parsed.has("--generate") {
        return Err(CliError::usage("generator options need --generate"));
    }
    let (fields, _) = custom_field_names(parsed)?;
    let time = now();
    let mut entry = Entry::new(title, time)?;
    if let Some(username) = parsed.str_value("--username")? {
        entry.set_username(username)?;
    }
    if let Some(url) = parsed.str_value("--url")? {
        entry.set_url(url)?;
    }
    entry.set_tags(parsed.str_values("--tag")?)?;
    entry.set_category(parsed.str_value("--category")?)?;
    entry.set_favorite(parsed.has("--favorite"));
    if parsed.has("--generate") {
        // Validate generator options before asking for any secret.
        generator_length(parsed)?;
    }

    let mut unlocked = ctx.unlock()?;
    let entries = unlocked.entries()?;
    if entries
        .iter()
        .any(|(_, existing)| existing.title() == entry.title())
    {
        return Err(title_conflict());
    }
    entry.set_password(entry_password(&mut ctx.prompter, parsed)?)?;
    if parsed.has("--notes") {
        entry.set_notes(entry_notes(&mut ctx.prompter)?)?;
    }
    read_custom_fields(
        &mut ctx.prompter,
        &mut entry,
        &fields,
        parsed.has("--hidden"),
    )?;
    ctx.prompter.ensure_consumed()?;
    let encoded = entry.encode()?;
    let (id, staged) = unlocked
        .session
        .insert_record(&unlocked.opened.snapshot, &encoded)?;
    unlocked.commit(&staged.snapshot)?;
    println!("Added entry {} ({})", short_id(&id), display(entry.title()));
    if parsed.has("--generate") {
        println!("A generated password was stored. Show it with lvault get --field password.");
    }
    Ok(OK)
}

/// Which entries a selector may match.
#[derive(Clone, Copy)]
enum Scope {
    /// Entries outside the trash.
    Live,
    /// Entries in the trash.
    Trashed,
    /// Every entry. Titles are unique across the trash, so this is unambiguous.
    All,
}

impl Scope {
    fn admits(self, entry: &Entry) -> bool {
        match self {
            Self::Live => !entry.is_trashed(),
            Self::Trashed => entry.is_trashed(),
            Self::All => true,
        }
    }
}

/// Find one entry within `scope` by full or unique-prefix identifier (at
/// least eight hex digits), exact title, or unique case-insensitive title.
fn select(entries: &[(RecordId, Entry)], selector: &str, scope: Scope) -> Result<usize, CliError> {
    let ambiguous =
        || CliError::usage("the selector matches more than one entry; use the entry id");
    let candidates: Vec<usize> = (0..entries.len())
        .filter(|&i| scope.admits(&entries[i].1))
        .collect();
    let lower = selector.to_ascii_lowercase();
    if (8..=32).contains(&lower.len()) && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        let matches: Vec<usize> = candidates
            .iter()
            .copied()
            .filter(|&i| hex(&entries[i].0).starts_with(&lower))
            .collect();
        match matches.as_slice() {
            // An id match wins only when no other entry has that exact title.
            [index] => {
                if candidates
                    .iter()
                    .any(|&i| i != *index && entries[i].1.title() == selector)
                {
                    return Err(ambiguous());
                }
                return Ok(*index);
            }
            [] => {}
            _ => return Err(ambiguous()),
        }
    }
    for exact in [true, false] {
        let matches: Vec<usize> = candidates
            .iter()
            .copied()
            .filter(|&i| {
                let title = entries[i].1.title();
                if exact {
                    title == selector
                } else {
                    title.to_lowercase() == selector.to_lowercase()
                }
            })
            .collect();
        match matches.as_slice() {
            [index] => return Ok(*index),
            [] => {}
            _ => return Err(ambiguous()),
        }
    }
    Err(CliError::not_found(match scope {
        Scope::Trashed => "entry not found in the trash",
        Scope::Live | Scope::All => "entry not found",
    }))
}

fn selector<'a>(parsed: &'a Parsed, command: &str) -> Result<&'a str, CliError> {
    parsed
        .positional_str(0, "entry selector")?
        .ok_or_else(|| CliError::usage(format!("{command} needs an entry id or title")))
}

fn get(ctx: &mut Context, parsed: &Parsed) -> Result<u8, CliError> {
    let selector = selector(parsed, "get")?;
    let field = parsed.str_value("--field")?;
    if let Some(field) = field
        && !matches!(
            field,
            "id" | "title" | "username" | "password" | "url" | "notes" | "category"
        )
    {
        return Err(CliError::usage(
            "--field must be id, title, username, password, url, notes, or category",
        ));
    }
    parsed.exclusive("--field", "--show-password")?;
    parsed.exclusive("--custom", "--show-password")?;
    parsed.exclusive("--custom", "--field")?;
    let custom = parsed.str_value("--custom")?;
    let unlocked = ctx.unlock()?;
    ctx.prompter.ensure_consumed()?;
    let entries = unlocked.entries()?;
    let (id, entry) = &entries[select(&entries, selector, Scope::Live)?];
    if let Some(name) = custom {
        let field = entry
            .custom_field(name)
            .ok_or_else(|| CliError::not_found("the entry has no custom field with that name"))?;
        // A hidden value is printed exactly, like --field password, so
        // scripts can use it; a text value is escaped like other fields.
        let value: Zeroizing<String> = Zeroizing::new(match field.kind() {
            CustomFieldKind::Hidden => field.value().to_owned(),
            CustomFieldKind::Text => display(field.value()),
        });
        println!("{}", *value);
        return Ok(OK);
    }
    if let Some(field) = field {
        let value: Zeroizing<String> = Zeroizing::new(match field {
            "id" => hex(id),
            "title" => display(entry.title()),
            "username" => display(entry.username()),
            // The password is printed exactly, so scripts can use it.
            "password" => entry.password().to_owned(),
            "url" => display(entry.url()),
            "category" => display(entry.category().unwrap_or_default()),
            _ => display_lines(entry.notes()),
        });
        println!("{}", *value);
        return Ok(OK);
    }
    let show = parsed.has("--show-password");
    let mut out = Zeroizing::new(String::new());
    let _ = writeln!(out, "id: {}", hex(id));
    let _ = writeln!(out, "title: {}", display(entry.title()));
    let _ = writeln!(out, "username: {}", display(entry.username()));
    if show {
        let _ = writeln!(out, "password: {}", display(entry.password()));
    } else if entry.password().is_empty() {
        let _ = writeln!(out, "password: (none)");
    } else {
        let _ = writeln!(
            out,
            "password: ******** (hidden; use --show-password or --field password)"
        );
    }
    let _ = writeln!(out, "url: {}", display(entry.url()));
    let _ = writeln!(out, "notes: {}", display(entry.notes()));
    let _ = writeln!(out, "tags: {}", display(&entry.tags().join(", ")));
    let _ = writeln!(
        out,
        "category: {}",
        entry
            .category()
            .map_or_else(|| "(none)".to_owned(), display)
    );
    for custom in entry.custom_fields() {
        let value = match custom.kind() {
            CustomFieldKind::Hidden if !show => {
                "******** (hidden; use --show-password or --custom NAME)".to_owned()
            }
            CustomFieldKind::Text | CustomFieldKind::Hidden => display(custom.value()),
        };
        let _ = writeln!(out, "field {}: {value}", display(custom.name()));
    }
    let _ = writeln!(
        out,
        "favorite: {}",
        if entry.favorite() { "yes" } else { "no" }
    );
    let _ = writeln!(
        out,
        "former passwords: {} (see lvault history)",
        entry.password_history().len()
    );
    let _ = writeln!(out, "created: {}", entry.created());
    let _ = write!(out, "modified: {}", entry.modified());
    println!("{}", *out);
    Ok(OK)
}

fn print_summary(entries: &[&(RecordId, Entry)]) {
    for (id, entry) in entries {
        let star = if entry.favorite() { " *" } else { "" };
        println!("{}  {}{star}", short_id(id), display(entry.title()));
    }
}

fn list(ctx: &mut Context, parsed: &Parsed) -> Result<u8, CliError> {
    let tag = parsed.str_value("--tag")?;
    let category = parsed.str_value("--category")?;
    let favorites = parsed.has("--favorites");
    let unlocked = ctx.unlock()?;
    ctx.prompter.ensure_consumed()?;
    let entries = unlocked.entries()?;
    let shown: Vec<_> = entries
        .iter()
        .filter(|(_, entry)| !entry.is_trashed())
        .filter(|(_, entry)| !favorites || entry.favorite())
        .filter(|(_, entry)| tag.is_none_or(|tag| entry.tags().iter().any(|t| t == tag)))
        .filter(|(_, entry)| category.is_none_or(|category| entry.category() == Some(category)))
        .collect();
    print_summary(&shown);
    Ok(OK)
}

fn search(ctx: &mut Context, parsed: &Parsed) -> Result<u8, CliError> {
    let query = parsed
        .positional_str(0, "search query")?
        .ok_or_else(|| CliError::usage("search needs a query"))?
        .to_lowercase();
    if query.is_empty() {
        return Err(CliError::usage("search needs a non-empty query"));
    }
    let unlocked = ctx.unlock()?;
    ctx.prompter.ensure_consumed()?;
    let entries = unlocked.entries()?;
    let shown: Vec<_> = entries
        .iter()
        .filter(|(_, entry)| !entry.is_trashed())
        .filter(|(_, entry)| {
            entry.title().to_lowercase().contains(&query)
                || entry.username().to_lowercase().contains(&query)
                || entry.url().to_lowercase().contains(&query)
                || entry
                    .category()
                    .is_some_and(|category| category.to_lowercase().contains(&query))
                || entry
                    .tags()
                    .iter()
                    .any(|tag| tag.to_lowercase().contains(&query))
        })
        .collect();
    print_summary(&shown);
    Ok(OK)
}

fn edit(ctx: &mut Context, parsed: &Parsed) -> Result<u8, CliError> {
    let selector = selector(parsed, "edit")?;
    parsed.exclusive("--password", "--generate")?;
    parsed.exclusive("--notes", "--clear-notes")?;
    parsed.exclusive("--favorite", "--no-favorite")?;
    parsed.exclusive("--category", "--clear-category")?;
    if uses_generator_options(parsed) && !parsed.has("--generate") {
        return Err(CliError::usage("generator options need --generate"));
    }
    let changes = EDIT_OPTIONS
        .iter()
        .filter(|option| !GENERATOR_OPTIONS.iter().any(|g| g.name == option.name))
        .filter(|option| option.name != "--hidden")
        .any(|option| parsed.has(option.name));
    if !changes {
        return Err(CliError::usage("edit needs at least one change"));
    }
    if parsed.has("--generate") {
        generator_length(parsed)?;
    }
    let (fields, removed_fields) = custom_field_names(parsed)?;
    let category = parsed.str_value("--category")?;
    if let Some(category) = category {
        // Validate before asking for any secret.
        Entry::new("probe", 0)?.set_category(Some(category))?;
    }
    let mut unlocked = ctx.unlock()?;
    let entries = unlocked.entries()?;
    let index = select(&entries, selector, Scope::Live)?;
    let (id, original) = &entries[index];
    let mut entry = original.clone();
    let time = now();
    if let Some(title) = parsed.str_value("--title")? {
        entry.set_title(title)?;
        if entries
            .iter()
            .any(|(other, existing)| other != id && existing.title() == entry.title())
        {
            return Err(title_conflict());
        }
    }
    for name in &removed_fields {
        if !entry.remove_custom_field(name) {
            return Err(CliError::not_found(
                "the entry has no custom field with that name; nothing was changed",
            ));
        }
    }
    if let Some(username) = parsed.str_value("--username")? {
        entry.set_username(username)?;
    }
    if let Some(url) = parsed.str_value("--url")? {
        entry.set_url(url)?;
    }
    if parsed.has("--favorite") {
        entry.set_favorite(true);
    }
    if parsed.has("--no-favorite") {
        entry.set_favorite(false);
    }
    if category.is_some() {
        entry.set_category(category)?;
    }
    if parsed.has("--clear-category") {
        entry.set_category(None)?;
    }
    let mut tags: Vec<String> = if parsed.has("--clear-tags") {
        Vec::new()
    } else {
        entry.tags().to_vec()
    };
    let removed = parsed.str_values("--remove-tag")?;
    tags.retain(|tag| !removed.contains(&tag.as_str()));
    tags.extend(parsed.str_values("--tag")?.into_iter().map(str::to_owned));
    entry.set_tags(tags)?;
    let mut history_dropped = false;
    if parsed.has("--password") || parsed.has("--generate") {
        // The replaced password goes to the history with this time.
        let change = entry.change_password(entry_password(&mut ctx.prompter, parsed)?, time)?;
        history_dropped = change == PasswordChange::HistoryDropped;
    }
    if parsed.has("--notes") {
        entry.set_notes(entry_notes(&mut ctx.prompter)?)?;
    }
    if parsed.has("--clear-notes") {
        entry.set_notes(Zeroizing::new(String::new()))?;
    }
    read_custom_fields(
        &mut ctx.prompter,
        &mut entry,
        &fields,
        parsed.has("--hidden"),
    )?;
    ctx.prompter.ensure_consumed()?;
    entry.set_modified(time.max(entry.created()));
    unlocked.put(id, &entry)?;
    println!(
        "Updated entry {} ({})",
        short_id(id),
        display(entry.title())
    );
    if history_dropped {
        eprintln!(
            "note: the previous password was too large to keep in the history, so the password history of this entry was emptied"
        );
    }
    Ok(OK)
}

/// Refuse a command that needs a yes/no answer when secrets come from
/// standard input and `--yes` is missing. Checked before unlocking.
fn require_yes_in_stdin_mode(
    ctx: &Context,
    parsed: &Parsed,
    command: &str,
) -> Result<bool, CliError> {
    let confirmed = parsed.has("--yes");
    if !confirmed && ctx.prompter.stdin_mode() {
        return Err(CliError::usage(format!(
            "{command} with --passphrase-stdin needs --yes"
        )));
    }
    Ok(confirmed)
}

fn remove(ctx: &mut Context, parsed: &Parsed) -> Result<u8, CliError> {
    let selector = selector(parsed, "remove")?;
    let purge = parsed.has("--purge");
    let confirmed = require_yes_in_stdin_mode(ctx, parsed, "remove")?;
    let mut unlocked = ctx.unlock()?;
    let entries = unlocked.entries()?;
    let scope = if purge { Scope::All } else { Scope::Live };
    let (id, entry) = &entries[select(&entries, selector, scope)?];
    ctx.prompter.ensure_consumed()?;
    let question = if purge {
        format!(
            "Permanently delete entry {} ({})? This cannot be undone.",
            short_id(id),
            display(entry.title())
        )
    } else {
        format!(
            "Move entry {} ({}) to the trash?",
            short_id(id),
            display(entry.title())
        )
    };
    if !confirmed && !ctx.prompter.confirm(&question)? {
        println!("Nothing was removed.");
        return Ok(OK);
    }
    if purge {
        let staged = unlocked
            .session
            .remove_record(&unlocked.opened.snapshot, id)?;
        unlocked.commit(&staged.snapshot)?;
        println!(
            "Permanently deleted entry {} ({})",
            short_id(id),
            display(entry.title())
        );
        return Ok(OK);
    }
    let mut trashed = entry.clone();
    let time = now();
    trashed.trash(time);
    trashed.set_modified(time.max(trashed.created()));
    unlocked.put(id, &trashed)?;
    println!(
        "Moved entry {} ({}) to the trash. Restore it with lvault untrash {}; lvault empty-trash deletes it permanently.",
        short_id(id),
        display(entry.title()),
        short_id(id)
    );
    Ok(OK)
}

fn trash_list(ctx: &mut Context) -> Result<u8, CliError> {
    let unlocked = ctx.unlock()?;
    ctx.prompter.ensure_consumed()?;
    let entries = unlocked.entries()?;
    for (id, entry) in entries.iter().filter(|(_, entry)| entry.is_trashed()) {
        println!(
            "{}  {}  (trashed {})",
            short_id(id),
            display(entry.title()),
            entry.trashed_at().unwrap_or_default()
        );
    }
    Ok(OK)
}

/// Whether an entry outside the trash, other than `id`, has this title.
fn live_title_exists(entries: &[(RecordId, Entry)], id: &RecordId, title: &str) -> bool {
    entries
        .iter()
        .any(|(other, entry)| other != id && !entry.is_trashed() && entry.title() == title)
}

fn untrash(ctx: &mut Context, parsed: &Parsed) -> Result<u8, CliError> {
    let selector = selector(parsed, "untrash")?;
    let mut unlocked = ctx.unlock()?;
    ctx.prompter.ensure_consumed()?;
    let entries = unlocked.entries()?;
    let (id, entry) = &entries[select(&entries, selector, Scope::Trashed)?];
    // This CLI keeps titles unique across the trash, but another writer of
    // the format may not have.
    if live_title_exists(&entries, id, entry.title()) {
        return Err(CliError::new(
            CONFLICT,
            "a live entry already has this title; rename it first. Nothing was changed",
        ));
    }
    let mut restored = entry.clone();
    restored.restore();
    restored.set_modified(now().max(restored.created()));
    unlocked.put(id, &restored)?;
    println!(
        "Restored entry {} ({}) from the trash",
        short_id(id),
        display(entry.title())
    );
    Ok(OK)
}

fn empty_trash(ctx: &mut Context, parsed: &Parsed) -> Result<u8, CliError> {
    let confirmed = require_yes_in_stdin_mode(ctx, parsed, "empty-trash")?;
    let mut unlocked = ctx.unlock()?;
    ctx.prompter.ensure_consumed()?;
    let entries = unlocked.entries()?;
    let ids: Vec<RecordId> = entries
        .iter()
        .filter(|(_, entry)| entry.is_trashed())
        .map(|(id, _)| *id)
        .collect();
    if ids.is_empty() {
        println!("The trash is empty; nothing was deleted.");
        return Ok(OK);
    }
    if !confirmed
        && !ctx.prompter.confirm(&format!(
            "Permanently delete {} entries in the trash? This cannot be undone.",
            ids.len()
        ))?
    {
        println!("Nothing was deleted.");
        return Ok(OK);
    }
    // Chain the removals so that one commit deletes every trashed entry.
    let mut staged: Option<Staged> = None;
    for id in &ids {
        let next = match &staged {
            None => unlocked
                .session
                .remove_record(&unlocked.opened.snapshot, id)?,
            Some(previous) => previous.session.remove_record(&previous.snapshot, id)?,
        };
        staged = Some(next);
    }
    if let Some(staged) = staged {
        unlocked.commit(&staged.snapshot)?;
    }
    println!("Permanently deleted {} entries from the trash.", ids.len());
    Ok(OK)
}

fn history(ctx: &mut Context, parsed: &Parsed) -> Result<u8, CliError> {
    let selector = selector(parsed, "history")?;
    parsed.exclusive("--clear", "--show-passwords")?;
    let clear = parsed.has("--clear");
    if parsed.has("--yes") && !clear {
        return Err(CliError::usage("--yes needs --clear"));
    }
    let confirmed = if clear {
        require_yes_in_stdin_mode(ctx, parsed, "history --clear")?
    } else {
        false
    };
    let mut unlocked = ctx.unlock()?;
    ctx.prompter.ensure_consumed()?;
    let entries = unlocked.entries()?;
    let (id, entry) = &entries[select(&entries, selector, Scope::Live)?];
    let former = entry.password_history();
    if !clear {
        if former.is_empty() {
            println!(
                "Entry {} ({}) has no former passwords.",
                short_id(id),
                display(entry.title())
            );
            return Ok(OK);
        }
        let show = parsed.has("--show-passwords");
        let mut out = Zeroizing::new(String::new());
        // Newest first; each line gives the time that password was replaced.
        for (number, item) in former.iter().rev().enumerate() {
            let _ = write!(out, "{}  replaced {}", number + 1, item.replaced_at());
            if show {
                let _ = write!(out, "  password: {}", display(item.password()));
            }
            out.push('\n');
        }
        print!("{}", *out);
        return Ok(OK);
    }
    if former.is_empty() {
        println!("There are no former passwords to clear.");
        return Ok(OK);
    }
    if !confirmed
        && !ctx.prompter.confirm(&format!(
            "Delete {} former password(s) of entry {} ({})? This cannot be undone.",
            former.len(),
            short_id(id),
            display(entry.title())
        ))?
    {
        println!("Nothing was cleared.");
        return Ok(OK);
    }
    let mut cleared = entry.clone();
    cleared.clear_password_history();
    cleared.set_modified(now().max(cleared.created()));
    unlocked.put(id, &cleared)?;
    println!(
        "Cleared the password history of entry {} ({})",
        short_id(id),
        display(entry.title())
    );
    Ok(OK)
}

fn duplicates(ctx: &mut Context) -> Result<u8, CliError> {
    let unlocked = ctx.unlock()?;
    ctx.prompter.ensure_consumed()?;
    let entries = unlocked.entries()?;
    let indexed: Vec<(usize, &Entry)> = entries
        .iter()
        .enumerate()
        .map(|(index, (_, entry))| (index, entry))
        .collect();
    let groups = duplicate_groups(&indexed);
    let describe = |members: &[usize]| {
        members
            .iter()
            .map(|&index| {
                let (id, entry) = &entries[index];
                format!("{} ({})", short_id(id), display(entry.title()))
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    for (heading, found) in [
        ("Entries that share a password", &groups.same_password),
        (
            "Entries with the same login (website host and username)",
            &groups.same_login,
        ),
    ] {
        if found.is_empty() {
            println!("{heading}: none");
            continue;
        }
        println!("{heading}:");
        for members in found {
            println!("  {}", describe(members));
        }
    }
    println!("Entries in the trash are not compared. Passwords are never shown.");
    Ok(OK)
}

fn backup(ctx: &mut Context, parsed: &Parsed) -> Result<u8, CliError> {
    let destination = PathBuf::from(
        parsed
            .positionals
            .first()
            .ok_or_else(|| CliError::usage("backup needs a destination path"))?,
    );
    refuse_existing(&destination)?;
    let unlocked = ctx.unlock()?;
    ctx.prompter.ensure_consumed()?;
    unlocked.entries()?;
    // Both this command and the store refuse an existing destination, so a
    // successful backup_to means this command created the file.
    unlocked.opened.store.backup_to(&destination)?;
    let count = verify_new_backup(&destination, || {
        let copy = VaultStore::open_untrusted_snapshot(&destination)
            .and_then(|store| store.load())
            .map_err(|_| CliError::runtime("the backup was written but could not be read back"))?;
        let verified = UnlockedVault::unlock(&copy, unlocked.passphrase.as_bytes())
            .and_then(|session| session.verify_all(&copy).map(|()| session))
            .map_err(|_| CliError::runtime("the backup was written but failed verification"))?;
        Ok(decode_entries(&verified, &copy)?.len())
    })?;
    println!(
        "Wrote a backup to {} and verified it by unlocking ({count} entries).",
        path_text(&destination)
    );
    Ok(OK)
}

/// Run `verify` on a backup this command just created. If verification
/// fails, remove the copy so an unverified file is never left behind, and say
/// whether the removal worked.
fn verify_new_backup<T>(
    destination: &Path,
    verify: impl FnOnce() -> Result<T, CliError>,
) -> Result<T, CliError> {
    verify().map_err(|error| {
        let outcome = match std::fs::remove_file(destination) {
            Ok(()) => "the unverified copy was removed".to_owned(),
            Err(removal) => format!(
                "the unverified copy at {} could not be removed ({}); delete it",
                path_text(destination),
                removal.kind()
            ),
        };
        CliError::new(error.code, format!("{}; {outcome}", error.message))
    })
}

fn recovery_passphrase(prompter: &mut Prompter) -> Result<Zeroizing<String>, CliError> {
    prompter.secret("Recovery passphrase: ", "recovery passphrase")
}

fn new_recovery_passphrase(prompter: &mut Prompter) -> Result<Zeroizing<String>, CliError> {
    let passphrase = prompter.new_secret(
        "New recovery passphrase: ",
        "Confirm new recovery passphrase: ",
        "new recovery passphrase",
    )?;
    check_new_passphrase(&passphrase)?;
    Ok(passphrase)
}

fn positional(parsed: &Parsed, index: usize, what: &str) -> Result<PathBuf, CliError> {
    parsed
        .positionals
        .get(index)
        .map(PathBuf::from)
        .ok_or_else(|| CliError::usage(format!("missing {what}")))
}

fn export(ctx: &mut Context, parsed: &Parsed) -> Result<u8, CliError> {
    let package = positional(parsed, 0, "package path")?;
    refuse_existing(&package)?;
    ctx.prompter.ensure_available()?;
    let (path, _) = ctx.vault_path()?;
    if !path.exists() {
        return Err(CliError::not_found(
            "no vault at the configured path; run lvault init to create one",
        ));
    }
    let passphrase = ctx.passphrase()?;
    let recovery = new_recovery_passphrase(&mut ctx.prompter)?;
    ctx.prompter.ensure_consumed()?;
    let summary =
        vault_recovery::export_vault(&path, passphrase.as_bytes(), recovery.as_bytes(), &package)?;
    println!(
        "Wrote an encrypted recovery package to {} ({} records, generation {}) and verified that it decrypts to the vault.",
        path_text(&package),
        summary.records,
        summary.generation.get()
    );
    Ok(OK)
}

fn verify_package_command(ctx: &mut Context, parsed: &Parsed) -> Result<u8, CliError> {
    let package = positional(parsed, 0, "package path")?;
    if !package.exists() {
        return Err(CliError::not_found("no recovery package at that path"));
    }
    ctx.prompter.ensure_available()?;
    let recovery = recovery_passphrase(&mut ctx.prompter)?;
    let passphrase = ctx.passphrase()?;
    ctx.prompter.ensure_consumed()?;
    let summary =
        vault_recovery::verify_package(&package, recovery.as_bytes(), passphrase.as_bytes())?;
    println!(
        "The recovery package decrypts, unlocks, and verifies ({} records, generation {}).",
        summary.records,
        summary.generation.get()
    );
    Ok(OK)
}

fn restore(ctx: &mut Context, parsed: &Parsed) -> Result<u8, CliError> {
    let profile = kdf_profile(parsed)?;
    let package = positional(parsed, 0, "package path")?;
    let destination = positional(parsed, 1, "destination vault path")?;
    if !package.exists() {
        return Err(CliError::not_found("no recovery package at that path"));
    }
    refuse_existing(&destination)?;
    ctx.prompter.ensure_available()?;
    let recovery = recovery_passphrase(&mut ctx.prompter)?;
    let passphrase = ctx.passphrase()?;
    ctx.prompter.ensure_consumed()?;
    let summary = vault_recovery::restore_vault(
        &package,
        recovery.as_bytes(),
        passphrase.as_bytes(),
        &destination,
        profile,
    )?;
    println!(
        "Restored {} records into a new vault at {}. The restored vault has a new identity and keys and opens with the same vault passphrase.",
        summary.records,
        path_text(&destination)
    );
    Ok(OK)
}

fn change_password(ctx: &mut Context, parsed: &Parsed) -> Result<u8, CliError> {
    let profile = kdf_profile(parsed)?;
    let mut unlocked = ctx.unlock()?;
    let new = new_passphrase(&mut ctx.prompter)?;
    ctx.prompter.ensure_consumed()?;
    let staged = unlocked.session.change_passphrase(
        &unlocked.opened.snapshot,
        unlocked.passphrase.as_bytes(),
        new.as_bytes(),
        profile,
    )?;
    unlocked.commit(&staged.snapshot)?;
    println!("Changed the vault passphrase.");
    Ok(OK)
}

fn rotate_key(ctx: &mut Context) -> Result<u8, CliError> {
    let mut unlocked = ctx.unlock()?;
    ctx.prompter.ensure_consumed()?;
    let staged = unlocked
        .session
        .rotate(&unlocked.opened.snapshot, unlocked.passphrase.as_bytes())?;
    unlocked.commit(&staged.snapshot)?;
    println!(
        "Rotated the vault key to generation {}.",
        staged.session.generation().get()
    );
    Ok(OK)
}

fn config_command(ctx: &Context, parsed: &Parsed) -> Result<u8, CliError> {
    let action = parsed.positional_str(0, "config action")?.unwrap_or("show");
    let key = parsed.positional_str(1, "configuration key")?;
    let value = parsed.positional_str(2, "configuration value")?;
    match (action, key, value) {
        ("show", None, None) => return config_show(ctx),
        ("keys", None, None) => {
            for (key, description) in config::KEYS {
                println!("{key:<16} {description}");
            }
        }
        ("path", None, None) => println!("{}", path_text(&config::file_path()?)),
        ("get", Some(key), None) => println!("{}", display(&config::get(key)?)),
        ("set", Some(key), Some(value)) => {
            let path = config::set(key, value)?;
            println!("Set {key} in {}", path_text(&path));
        }
        ("unset", Some(key), None) => {
            let (path, removed) = config::unset(key)?;
            if removed {
                println!("Removed {key} from {}", path_text(&path));
            } else {
                println!("{key} was not set; nothing changed");
            }
        }
        _ => {
            return Err(CliError::usage(
                "config takes show, keys, path, get KEY, set KEY VALUE, or unset KEY",
            ));
        }
    }
    Ok(OK)
}

fn config_show(ctx: &Context) -> Result<u8, CliError> {
    let file = config::file_path()?;
    let settings = config::load()?;
    let (path, source) = ctx.vault_path()?;
    let profile = KdfProfile::V1_DEFAULT;
    println!("vault: {}", path_text(&path));
    println!("vault source: {source}");
    println!(
        "secret input: {}",
        if ctx.prompter.stdin_mode() {
            "standard input, one line per prompt (--passphrase-stdin)"
        } else {
            "hidden terminal prompt"
        }
    );
    println!(
        "new passphrase KDF: Argon2id, {} KiB, {} passes, {} lanes",
        profile.memory_kib, profile.passes, profile.lanes
    );
    println!(
        "configuration file: {} ({})",
        path_text(&file),
        if file.exists() {
            "present"
        } else {
            "not present"
        }
    );
    match settings.generate_length {
        Some(length) => println!("generate.length: {length} (configuration file)"),
        None => println!("generate.length: {DEFAULT_LENGTH} (built-in default)"),
    }
    Ok(OK)
}

fn completions_command(parsed: &Parsed) -> Result<u8, CliError> {
    let shell = parsed
        .positional_str(0, "shell name")?
        .ok_or_else(|| CliError::usage("completions needs bash, zsh, fish, or powershell"))?;
    let script = completions::script(shell)
        .ok_or_else(|| CliError::usage("the shell must be bash, zsh, fish, or powershell"))?;
    print!("{script}");
    Ok(OK)
}

fn doctor(ctx: &Context) -> Result<u8, CliError> {
    let (path, _) = ctx.vault_path()?;
    println!("vault: {}", path_text(&path));
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            println!("error: no vault file at this path");
            return Err(CliError::not_found("no vault at the configured path"));
        }
        Err(error) => {
            return Err(CliError::runtime(format!(
                "could not inspect the vault file: {}",
                error.kind()
            )));
        }
    };
    let mut problems = 0;
    if metadata.is_file() {
        println!("ok: vault file exists ({} bytes)", metadata.len());
    } else {
        println!("error: the vault path is not a regular file");
        problems += 1;
    }
    let mut journal = false;
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        if Path::new(&sidecar).exists() {
            if suffix == "-journal" {
                journal = true;
                println!(
                    "warning: a rollback journal from an interrupted write is present; the next command that opens the vault recovers it"
                );
            } else {
                println!("error: unexpected {suffix} sidecar; v1 vaults never use WAL mode");
                problems += 1;
            }
        }
    }
    if !journal && problems == 0 {
        println!("ok: no journal sidecars");
    }
    report_permissions(&metadata);
    // TODO: report stale lvault temporary files next to the vault once
    // vault-storage exposes a function that finds them. Do not guess their
    // names here; the storage crate owns the temporary-file scheme.
    if journal || problems > 0 {
        println!("skipped: schema verification (resolve the findings above first)");
    } else {
        match VaultStore::open_untrusted_snapshot(&path).and_then(|store| store.load()) {
            Ok(snapshot) => match snapshot.validate_structure() {
                Ok(()) => println!(
                    "ok: v1 schema and structure verified without a passphrase (format version {FORMAT_VERSION}, generation {}, {} records)",
                    snapshot.header.active_generation,
                    snapshot.records.len()
                ),
                Err(_) => {
                    println!("error: the stored rows are structurally invalid");
                    problems += 1;
                }
            },
            Err(error) => {
                println!("error: {}", CliError::from(error).message);
                problems += 1;
            }
        }
    }
    println!(
        "note: doctor does not authenticate the vault; run lvault unlock to verify every entry"
    );
    if problems > 0 {
        return Err(CliError::runtime(format!(
            "doctor found {problems} problem(s)"
        )));
    }
    Ok(OK)
}

#[cfg(unix)]
fn report_permissions(metadata: &std::fs::Metadata) {
    use std::os::unix::fs::PermissionsExt;
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 == 0 {
        println!("ok: permissions {mode:o} allow only the owner");
    } else {
        println!("warning: permissions {mode:o} allow access by other users; run chmod 600");
    }
}

#[cfg(not(unix))]
fn report_permissions(metadata: &std::fs::Metadata) {
    if metadata.permissions().readonly() {
        println!("warning: the vault file is read-only, so changes will fail");
    }
    println!("not checked: access control lists on this platform");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(title: &str) -> Entry {
        Entry::new(title, 0).unwrap()
    }

    fn id(first: u8) -> RecordId {
        let mut bytes = [0x11; 16];
        bytes[0] = first;
        RecordId::new(bytes).unwrap()
    }

    #[test]
    fn selection_by_id_prefix_and_title() {
        let entries = vec![
            (id(0xaa), entry("Mail")),
            (id(0xab), entry("mail")),
            (id(0xcd), entry("Bank")),
        ];
        assert_eq!(select(&entries, "aa111111", Scope::Live).unwrap(), 0);
        let shadowed = vec![(id(0xaa), entry("Mail")), (id(0xcd), entry("aa111111"))];
        assert_eq!(
            select(&shadowed, "aa111111", Scope::Live).unwrap_err().code,
            crate::error::USAGE
        );
        assert_eq!(select(&entries, &hex(&id(0xcd)), Scope::Live).unwrap(), 2);
        assert_eq!(select(&entries, "Mail", Scope::Live).unwrap(), 0);
        assert_eq!(select(&entries, "bank", Scope::Live).unwrap(), 2);
        assert_eq!(
            select(&entries, "MAIL", Scope::Live).unwrap_err().code,
            crate::error::USAGE
        );
        assert_eq!(
            select(&entries, "missing", Scope::Live).unwrap_err().code,
            crate::error::NOT_FOUND
        );
    }

    #[test]
    fn restoring_detects_a_live_entry_with_the_same_title() {
        let mut trashed = entry("Mail");
        trashed.trash(1);
        let mut entries = vec![(id(0xaa), trashed), (id(0xab), entry("Mail"))];
        assert!(live_title_exists(&entries, &id(0xaa), "Mail"));
        entries[1].1.trash(1);
        assert!(!live_title_exists(&entries, &id(0xaa), "Mail"));
    }

    #[test]
    fn selection_respects_the_trash_scope() {
        let mut trashed = entry("Old");
        trashed.trash(5);
        let entries = vec![(id(0xaa), entry("Mail")), (id(0xbb), trashed)];
        assert_eq!(
            select(&entries, "Old", Scope::Live).unwrap_err().code,
            crate::error::NOT_FOUND
        );
        assert_eq!(select(&entries, "old", Scope::Trashed).unwrap(), 1);
        assert_eq!(
            select(&entries, "Mail", Scope::Trashed).unwrap_err().code,
            crate::error::NOT_FOUND
        );
        assert_eq!(select(&entries, "bb111111", Scope::All).unwrap(), 1);
        assert_eq!(select(&entries, "Mail", Scope::All).unwrap(), 0);
    }

    #[test]
    fn a_backup_that_fails_verification_is_removed() {
        let dir = std::env::temp_dir().join(format!("lvault-backup-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("copy.lvault");
        std::fs::write(&copy, b"synthetic backup bytes").unwrap();
        let error = verify_new_backup::<()>(&copy, || {
            Err(CliError::runtime(
                "the backup was written but failed verification",
            ))
        })
        .unwrap_err();
        assert_eq!(error.code, crate::error::RUNTIME);
        assert!(error.message.contains("failed verification"));
        assert!(error.message.contains("the unverified copy was removed"));
        assert!(!copy.exists());

        // A verified copy is kept.
        std::fs::write(&copy, b"synthetic backup bytes").unwrap();
        assert_eq!(verify_new_backup(&copy, || Ok(7)).unwrap(), 7);
        assert!(copy.exists());

        // A failed removal is reported with the path.
        let missing = dir.join("never-written.lvault");
        let error =
            verify_new_backup::<()>(&missing, || Err(CliError::runtime("failed"))).unwrap_err();
        assert!(error.message.contains("could not be removed"));
        assert!(error.message.contains("never-written.lvault"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
