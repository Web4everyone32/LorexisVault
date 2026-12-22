//! End-to-end tests of the entry version 2 features through the built
//! `lvault` binary: password history, the trash, categories, custom fields,
//! duplicate reports, and the entry size limit.
//!
//! Every secret is synthetic and reaches the binary only through standard
//! input with `--passphrase-stdin`. Vaults use the test-only minimum KDF
//! profile, and each test works in its own directory under the Cargo target
//! temporary directory with the data-directory variables pointed into it.

use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PASSPHRASE: &str = "synthetic-vault-passphrase-77";
const FIRST: &str = "synthetic-first-password-Aa1";
const SECOND: &str = "synthetic-second-password-Bb2";
const THIRD: &str = "synthetic-third-password-Cc3";
const HIDDEN_VALUE: &str = "synthetic-hidden-pin-9157";
const TEXT_VALUE: &str = "synthetic-account-number-text";

struct Sandbox {
    dir: PathBuf,
    vault: PathBuf,
    transcript: Vec<u8>,
}

impl Sandbox {
    fn new(name: &str) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("lvault-entry-features")
            .join(name);
        if dir.exists() {
            std::fs::remove_dir_all(&dir).expect("remove the previous test directory");
        }
        std::fs::create_dir_all(&dir).expect("create the test directory");
        let vault = dir.join("vault.lvault");
        let mut sandbox = Self {
            dir,
            vault,
            transcript: Vec::new(),
        };
        let output = sandbox.vault(
            &["init", "--kdf-profile", "minimum"],
            &lines(&[PASSPHRASE, PASSPHRASE]),
        );
        expect(&output, 0);
        sandbox
    }

    fn vault(&mut self, args: &[&str], stdin: &str) -> Output {
        let data = self.dir.join("data");
        let mut child = Command::new(env!("CARGO_BIN_EXE_lvault"))
            .arg("--vault")
            .arg(&self.vault)
            .arg("--passphrase-stdin")
            .args(args.iter().map(OsStr::new))
            .env_remove("LVAULT_VAULT")
            .env_remove("LVAULT_CONFIG")
            .env("APPDATA", &data)
            .env("XDG_DATA_HOME", &data)
            .env("XDG_CONFIG_HOME", &data)
            .env("HOME", &data)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the built lvault executable");
        let mut input = child.stdin.take().expect("piped stdin");
        match input.write_all(stdin.as_bytes()) {
            Err(error) if error.kind() != std::io::ErrorKind::BrokenPipe => {
                panic!("write standard input: {error}")
            }
            _ => {}
        }
        drop(input);
        let output = child.wait_with_output().expect("wait for lvault");
        self.transcript.extend_from_slice(&output.stdout);
        self.transcript.extend_from_slice(&output.stderr);
        output
    }

    /// Run a command whose only secret is the vault passphrase.
    fn plain(&mut self, args: &[&str]) -> Output {
        self.vault(args, &lines(&[PASSPHRASE]))
    }

    /// Add an entry with `password` and return its short id.
    fn add(&mut self, title: &str, password: &str, extra: &[&str]) -> String {
        let mut args = vec!["add", title];
        args.extend(extra);
        let output = self.vault(&args, &lines(&[PASSPHRASE, password, password]));
        expect(&output, 0);
        stdout(&output)
            .split_whitespace()
            .nth(2)
            .expect("the added entry id")
            .to_owned()
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.vault).expect("read the vault")
    }
}

fn lines(values: &[&str]) -> String {
    values.iter().map(|value| format!("{value}\n")).collect()
}

fn stdout(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).expect("UTF-8 stdout")
}

fn stderr(output: &Output) -> &str {
    std::str::from_utf8(&output.stderr).expect("UTF-8 stderr")
}

#[track_caller]
fn expect(output: &Output, code: i32) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

#[test]
fn edit_records_password_history_and_history_lists_and_clears_it() {
    let mut sandbox = Sandbox::new("history");
    sandbox.add("Mail", FIRST, &[]);
    let output = sandbox.plain(&["history", "Mail"]);
    expect(&output, 0);
    assert!(stdout(&output).contains("no former passwords"));

    let output = sandbox.vault(
        &["edit", "Mail", "--password"],
        &lines(&[PASSPHRASE, SECOND, SECOND]),
    );
    expect(&output, 0);
    let output = sandbox.vault(
        &["edit", "Mail", "--password"],
        &lines(&[PASSPHRASE, THIRD, THIRD]),
    );
    expect(&output, 0);
    // Setting the same password again records nothing.
    let output = sandbox.vault(
        &["edit", "Mail", "--password"],
        &lines(&[PASSPHRASE, THIRD, THIRD]),
    );
    expect(&output, 0);
    // A generated password also records the replaced one.
    let output = sandbox.plain(&["edit", "Mail", "--generate"]);
    expect(&output, 0);

    let output = sandbox.plain(&["history", "Mail"]);
    expect(&output, 0);
    let shown = stdout(&output);
    let rows: Vec<&str> = shown.lines().collect();
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert!(rows[0].starts_with("1  replaced "), "{rows:?}");
    for secret in [FIRST, SECOND, THIRD] {
        assert!(!shown.contains(secret), "history printed a password");
    }

    let output = sandbox.plain(&["history", "Mail", "--show-passwords"]);
    expect(&output, 0);
    let rows: Vec<String> = stdout(&output).lines().map(str::to_owned).collect();
    assert!(rows[0].ends_with(&format!("password: {THIRD}")), "{rows:?}");
    assert!(
        rows[1].ends_with(&format!("password: {SECOND}")),
        "{rows:?}"
    );
    assert!(rows[2].ends_with(&format!("password: {FIRST}")), "{rows:?}");

    let output = sandbox.plain(&["get", "Mail"]);
    expect(&output, 0);
    assert!(stdout(&output).contains("former passwords: 3"));

    // Clearing needs --yes in stdin mode, checked before unlocking, and --yes
    // means nothing without --clear.
    let before = sandbox.bytes();
    let output = sandbox.vault(&["history", "Mail", "--clear"], "");
    expect(&output, 2);
    assert!(stderr(&output).contains("needs --yes"));
    let output = sandbox.plain(&["history", "Mail", "--yes"]);
    expect(&output, 2);
    let output = sandbox.plain(&["history", "Mail", "--clear", "--show-passwords", "--yes"]);
    expect(&output, 2);
    assert_eq!(sandbox.bytes(), before);

    let output = sandbox.plain(&["history", "Mail", "--clear", "--yes"]);
    expect(&output, 0);
    assert!(stdout(&output).contains("Cleared the password history"));
    let output = sandbox.plain(&["history", "Mail"]);
    expect(&output, 0);
    assert!(stdout(&output).contains("no former passwords"));
    let output = sandbox.plain(&["history", "Mail", "--clear", "--yes"]);
    expect(&output, 0);
    assert!(stdout(&output).contains("no former passwords to clear"));
    let output = sandbox.plain(&["history", "Missing"]);
    expect(&output, 5);

    for secret in [PASSPHRASE, FIRST, SECOND, THIRD] {
        assert!(!contains(&sandbox.bytes(), secret), "vault holds {secret}");
    }
    assert!(!contains(&sandbox.transcript, PASSPHRASE));
}

#[test]
fn removed_entries_wait_in_the_trash_until_restored_or_purged() {
    let mut sandbox = Sandbox::new("trash");
    let mail = sandbox.add("Mail", FIRST, &[]);
    sandbox.add("Bank", SECOND, &[]);
    let output = sandbox.vault(
        &["edit", "Mail", "--notes"],
        &lines(&[PASSPHRASE, "synthetic-trash-notes"]),
    );
    expect(&output, 0);

    let output = sandbox.vault(&["remove", "Mail"], "");
    expect(&output, 2);
    let output = sandbox.plain(&["remove", "Mail", "--yes"]);
    expect(&output, 0);
    assert!(stdout(&output).contains("to the trash"));
    assert!(stdout(&output).contains("lvault untrash"));

    // Trashed entries are hidden from the ordinary commands.
    let output = sandbox.plain(&["list"]);
    expect(&output, 0);
    assert!(!stdout(&output).contains("Mail"));
    assert!(stdout(&output).contains("Bank"));
    let output = sandbox.plain(&["search", "mail"]);
    expect(&output, 0);
    assert!(stdout(&output).is_empty());
    for args in [
        &["get", "Mail"][..],
        &["get", &mail],
        &["edit", "Mail", "--favorite"],
        &["history", "Mail"],
        &["remove", "Mail", "--yes"],
    ] {
        let output = sandbox.plain(args);
        expect(&output, 5);
    }
    // Titles stay unique across the trash.
    let output = sandbox.vault(&["add", "Mail"], &lines(&[PASSPHRASE, FIRST, FIRST]));
    expect(&output, 4);
    assert!(stderr(&output).contains("trash"));
    let output = sandbox.plain(&["edit", "Bank", "--title", "Mail"]);
    expect(&output, 4);

    let output = sandbox.plain(&["trash"]);
    expect(&output, 0);
    let rows: Vec<&str> = stdout(&output).lines().collect();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(
        rows[0].starts_with(&format!("{mail}  Mail  (trashed ")),
        "{rows:?}"
    );

    // untrash matches only trashed entries.
    let output = sandbox.plain(&["untrash", "Bank"]);
    expect(&output, 5);
    assert!(stderr(&output).contains("not found in the trash"));
    let output = sandbox.plain(&["untrash", &mail]);
    expect(&output, 0);
    assert!(stdout(&output).contains("Restored entry"));
    let output = sandbox.plain(&["get", "Mail"]);
    expect(&output, 0);
    assert!(stdout(&output).contains("notes: synthetic-trash-notes"));
    let output = sandbox.plain(&["get", "Mail", "--field", "password"]);
    assert_eq!(stdout(&output).trim_end(), FIRST);
    let output = sandbox.plain(&["trash"]);
    expect(&output, 0);
    assert!(stdout(&output).is_empty());

    // --purge deletes permanently, also from the trash.
    let output = sandbox.plain(&["remove", "Mail", "--yes"]);
    expect(&output, 0);
    let output = sandbox.vault(&["remove", "Mail", "--purge"], "");
    expect(&output, 2);
    let output = sandbox.plain(&["remove", "Mail", "--purge", "--yes"]);
    expect(&output, 0);
    assert!(stdout(&output).contains("Permanently deleted entry"));
    let output = sandbox.vault(&["status"], "");
    assert!(stdout(&output).contains("records: 1"));
    let output = sandbox.plain(&["remove", "Bank", "--purge", "--yes"]);
    expect(&output, 0);
    let output = sandbox.vault(&["status"], "");
    assert!(stdout(&output).contains("records: 0"));

    // empty-trash deletes every trashed entry in one write.
    for title in ["One", "Two", "Three"] {
        sandbox.add(title, THIRD, &[]);
    }
    for title in ["One", "Two"] {
        let output = sandbox.plain(&["remove", title, "--yes"]);
        expect(&output, 0);
    }
    let output = sandbox.vault(&["empty-trash"], "");
    expect(&output, 2);
    assert!(stderr(&output).contains("needs --yes"));
    let output = sandbox.plain(&["empty-trash", "--yes"]);
    expect(&output, 0);
    assert!(stdout(&output).contains("Permanently deleted 2 entries"));
    let output = sandbox.vault(&["status"], "");
    assert!(stdout(&output).contains("records: 1"));
    let output = sandbox.plain(&["list"]);
    assert!(stdout(&output).contains("Three"));
    let output = sandbox.plain(&["empty-trash", "--yes"]);
    expect(&output, 0);
    assert!(stdout(&output).contains("The trash is empty"));
    let output = sandbox.plain(&["unlock"]);
    expect(&output, 0);
    assert!(stdout(&output).contains("verified 1 entries"));
}

#[test]
fn categories_label_filter_and_clear() {
    let mut sandbox = Sandbox::new("categories");
    sandbox.add("Mail", FIRST, &["--category", "Work"]);
    sandbox.add("Bank", SECOND, &[]);
    let output = sandbox.plain(&["edit", "Bank", "--category", "Finance"]);
    expect(&output, 0);

    let output = sandbox.plain(&["list", "--category", "Work"]);
    expect(&output, 0);
    assert_eq!(stdout(&output).lines().count(), 1);
    assert!(stdout(&output).contains("Mail"));
    let output = sandbox.plain(&["list", "--category", "work"]);
    expect(&output, 0);
    assert!(stdout(&output).is_empty(), "category filters match exactly");
    let output = sandbox.plain(&["search", "finance"]);
    assert!(stdout(&output).contains("Bank"));

    let output = sandbox.plain(&["get", "Mail"]);
    assert!(stdout(&output).contains("category: Work"));
    let output = sandbox.plain(&["get", "Bank", "--field", "category"]);
    assert_eq!(stdout(&output).trim_end(), "Finance");

    let output = sandbox.plain(&["edit", "Mail", "--clear-category"]);
    expect(&output, 0);
    let output = sandbox.plain(&["get", "Mail"]);
    assert!(stdout(&output).contains("category: (none)"));
    let output = sandbox.plain(&["list", "--category", "Work"]);
    assert!(stdout(&output).is_empty());

    // Invalid labels and conflicting options exit 2 before any secret is read.
    let before = sandbox.bytes();
    for args in [
        &["edit", "Mail", "--category", "bad\u{1b}label"][..],
        &["edit", "Mail", "--category", "   "],
        &["edit", "Mail", "--category", "a\u{202e}b"],
        &["edit", "Mail", "--category", "A", "--clear-category"],
    ] {
        let output = sandbox.vault(args, "");
        expect(&output, 2);
        assert!(!stderr(&output).contains("label"), "{args:?}");
    }
    let output = sandbox.vault(&["add", "New", "--category", "bad\u{7}"], "");
    expect(&output, 2);
    assert_eq!(sandbox.bytes(), before);
}

#[test]
fn custom_fields_are_prompted_and_hidden_fields_shown_only_on_request() {
    let mut sandbox = Sandbox::new("custom-fields");
    let output = sandbox.vault(
        &["add", "Mail", "--field-set", "pin", "--hidden"],
        &lines(&[PASSPHRASE, FIRST, FIRST, HIDDEN_VALUE]),
    );
    expect(&output, 0);
    let output = sandbox.vault(
        &[
            "edit",
            "Mail",
            "--field-set",
            "account",
            "--field-set",
            "note",
        ],
        &lines(&[PASSPHRASE, TEXT_VALUE, "synthetic\u{1b}[2Jvalue"]),
    );
    expect(&output, 0);

    let output = sandbox.plain(&["get", "Mail"]);
    expect(&output, 0);
    let shown = stdout(&output);
    assert!(
        shown.contains(&format!("field account: {TEXT_VALUE}")),
        "{shown}"
    );
    assert!(
        shown.contains("field note: synthetic\\u{1b}[2Jvalue"),
        "{shown}"
    );
    assert!(shown.contains("field pin: ******** (hidden"), "{shown}");
    assert!(!shown.contains(HIDDEN_VALUE));
    assert!(!shown.contains('\u{1b}'));

    let output = sandbox.plain(&["get", "Mail", "--show-password"]);
    assert!(stdout(&output).contains(&format!("field pin: {HIDDEN_VALUE}")));
    let output = sandbox.plain(&["get", "Mail", "--custom", "pin"]);
    expect(&output, 0);
    assert_eq!(stdout(&output).trim_end(), HIDDEN_VALUE);
    let output = sandbox.plain(&["get", "Mail", "--custom", "note"]);
    assert_eq!(stdout(&output).trim_end(), "synthetic\\u{1b}[2Jvalue");
    let output = sandbox.plain(&["get", "Mail", "--custom", "synthetic-missing"]);
    expect(&output, 5);
    assert!(!stderr(&output).contains("synthetic-missing"));
    for args in [
        &["get", "Mail", "--custom", "pin", "--field", "title"][..],
        &["get", "Mail", "--custom", "pin", "--show-password"],
    ] {
        let output = sandbox.vault(args, "");
        expect(&output, 2);
    }

    // Replacing a hidden field without --hidden keeps it hidden.
    let output = sandbox.vault(
        &["edit", "Mail", "--field-set", "pin"],
        &lines(&[PASSPHRASE, "synthetic-new-pin-4402"]),
    );
    expect(&output, 0);
    let output = sandbox.plain(&["get", "Mail"]);
    assert!(stdout(&output).contains("field pin: ******** (hidden"));
    assert!(!stdout(&output).contains("synthetic-new-pin-4402"));

    // Mistakes exit 2 or 5 without changing the vault.
    let before = sandbox.bytes();
    let cases: &[(&[&str], i32)] = &[
        (&["edit", "Mail", "--hidden"], 2),
        (&["add", "New", "--hidden"], 2),
        (&["edit", "Mail", "--field-set", "a", "--field-set", "a"], 2),
        (
            &["edit", "Mail", "--field-set", "a", "--field-remove", "a"],
            2,
        ),
        (&["edit", "Mail", "--field-set", "bad\u{1b}name"], 2),
        (&["edit", "Mail", "--field-remove", "synthetic-missing"], 5),
    ];
    for (args, code) in cases {
        let output = sandbox.vault(args, &lines(&[PASSPHRASE, "synthetic-unused"]));
        expect(&output, *code);
        assert!(!stderr(&output).contains("synthetic-missing"), "{args:?}");
    }
    assert_eq!(sandbox.bytes(), before);

    let output = sandbox.plain(&["edit", "Mail", "--field-remove", "account"]);
    expect(&output, 0);
    let output = sandbox.plain(&["get", "Mail"]);
    assert!(!stdout(&output).contains("field account"));
    assert!(stdout(&output).contains("field note"));

    for secret in [HIDDEN_VALUE, TEXT_VALUE, "synthetic-new-pin-4402"] {
        assert!(!contains(&sandbox.bytes(), secret), "vault holds {secret}");
    }
}

#[test]
fn duplicates_reports_groups_without_showing_passwords() {
    let mut sandbox = Sandbox::new("duplicates");
    let output = sandbox.plain(&["duplicates"]);
    expect(&output, 0);
    assert!(stdout(&output).contains("Entries that share a password: none"));

    let alpha = sandbox.add("Alpha", FIRST, &[]);
    let beta = sandbox.add("Beta", FIRST, &[]);
    let login = [
        "--username",
        "synthetic-user",
        "--url",
        "https://www.example.test/login",
    ];
    let gamma = sandbox.add("Gamma", SECOND, &login);
    let delta = sandbox.add(
        "Delta",
        THIRD,
        &[
            "--username",
            "synthetic-user",
            "--url",
            "https://EXAMPLE.test:443/other",
        ],
    );
    // A trashed entry with a shared password is not compared.
    sandbox.add("Trashed", FIRST, &[]);
    let output = sandbox.plain(&["remove", "Trashed", "--yes"]);
    expect(&output, 0);

    let output = sandbox.plain(&["duplicates"]);
    expect(&output, 0);
    let shown = stdout(&output);
    assert!(
        shown.contains(&format!("  {alpha} (Alpha), {beta} (Beta)\n")),
        "{shown}"
    );
    assert!(
        shown.contains(&format!("  {delta} (Delta), {gamma} (Gamma)\n")),
        "{shown}"
    );
    assert!(!shown.contains("Trashed"));
    for secret in [FIRST, SECOND, THIRD, "synthetic-user"] {
        assert!(!shown.contains(secret), "duplicates printed {secret}");
    }
}

#[test]
fn oversized_entries_exit_2_without_changes() {
    let mut sandbox = Sandbox::new("too-large");
    sandbox.add("Mail", FIRST, &[]);
    let before = sandbox.bytes();
    let notes = "n".repeat(32 * 1024);
    let value = "v".repeat(32 * 1024);
    let output = sandbox.vault(
        &["add", "Big", "--notes", "--field-set", "blob"],
        &lines(&[PASSPHRASE, FIRST, FIRST, &notes, &value]),
    );
    expect(&output, 2);
    assert!(
        stderr(&output).contains("the entry would exceed the 64 KiB limit"),
        "{}",
        stderr(&output)
    );
    let output = sandbox.vault(
        &["edit", "Mail", "--notes", "--field-set", "blob"],
        &lines(&[PASSPHRASE, &notes, &value]),
    );
    expect(&output, 2);
    assert!(stderr(&output).contains("64 KiB"));
    assert_eq!(sandbox.bytes(), before);
}

#[test]
fn a_password_change_that_cannot_keep_history_says_so() {
    let mut sandbox = Sandbox::new("history-dropped");
    let old = "o".repeat(4096);
    let new = "w".repeat(4096);
    sandbox.add("Full", &old, &[]);
    // Fill the entry so that the old password no longer fits in the history.
    let notes = "n".repeat(32 * 1024);
    let filler = "f".repeat(64 * 1024 - 32 * 1024 - 4096 - 2000);
    let output = sandbox.vault(
        &["edit", "Full", "--notes", "--field-set", "filler"],
        &lines(&[PASSPHRASE, &notes, &filler]),
    );
    expect(&output, 0);
    let output = sandbox.vault(
        &["edit", "Full", "--password"],
        &lines(&[PASSPHRASE, &new, &new]),
    );
    expect(&output, 0);
    assert!(
        stderr(&output).contains("too large to keep in the history"),
        "{}",
        stderr(&output)
    );
    assert!(!contains(&output.stderr, &old));
    let output = sandbox.plain(&["history", "Full"]);
    expect(&output, 0);
    assert!(stdout(&output).contains("no former passwords"));
    let output = sandbox.plain(&["get", "Full", "--field", "password"]);
    assert_eq!(stdout(&output).trim_end(), new);
}

#[test]
fn field_set_refuses_a_value_in_the_argument() {
    let mut sandbox = Sandbox::new("field-value-argument");
    for args in [
        &["add", "A", "--field-set", "pin=SYNTH1234", "--hidden"][..],
        &["add", "A", "--field-set=pin=SYNTH1234", "--hidden"][..],
    ] {
        let output = sandbox.vault(args, &lines(&[PASSPHRASE]));
        expect(&output, 2);
        assert!(stderr(&output).contains("takes only a name"));
        assert!(!stderr(&output).contains("SYNTH1234"));
    }
    let output = sandbox.vault(&["list"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert!(stdout(&output).is_empty());
}

/// ADR 0007: the stored record length shows only the padding bucket.
#[test]
fn stored_record_lengths_hide_content_sizes() {
    let mut sandbox = Sandbox::new("record-lengths");
    for (title, notes) in [("A", "n".to_owned()), ("Longer title", "n".repeat(120))] {
        let output = sandbox.vault(
            &["add", title, "--notes"],
            &lines(&[PASSPHRASE, "synthetic-pw", "synthetic-pw", &notes]),
        );
        expect(&output, 0);
    }
    let lengths = |sandbox: &Sandbox| -> Vec<usize> {
        vault_storage::VaultStore::open(&sandbox.vault)
            .unwrap()
            .load()
            .unwrap()
            .records
            .iter()
            .map(|record| record.envelope.len())
            .collect()
    };
    let small = lengths(&sandbox);
    assert_eq!(small.len(), 2);
    assert_eq!(small[0], small[1]);
    // The comparison is not vacuous: a larger bucket gives a longer record.
    let output = sandbox.vault(
        &["add", "Big", "--notes"],
        &lines(&[PASSPHRASE, "synthetic-pw", "synthetic-pw", &"n".repeat(400)]),
    );
    expect(&output, 0);
    assert!(lengths(&sandbox).iter().any(|len| *len > small[0]));
}
