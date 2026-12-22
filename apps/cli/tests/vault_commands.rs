//! End-to-end tests of the vault commands against the built `lvault` binary.
//!
//! Every secret is synthetic. Secrets reach the binary only through standard
//! input with `--passphrase-stdin`, vaults use the test-only minimum KDF
//! profile, and every test works in its own directory under the Cargo target
//! temporary directory. Data-directory variables point into that directory,
//! so no test can touch a real user vault.

use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PASSPHRASE: &str = "synthetic-vault-passphrase-41";
const ENTRY_PASSWORD: &str = "synthetic-entry-password-Zq8";
const NOTES: &str = "synthetic-notes-recovery-hint";
const USERNAME: &str = "synthetic-user@example.test";
const URL: &str = "https://mail.example.test/login";

struct Sandbox {
    dir: PathBuf,
    vault: PathBuf,
    /// Every stdout and stderr produced, to check for leaked secrets.
    transcript: Vec<u8>,
}

impl Sandbox {
    fn new(name: &str) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("lvault-cli")
            .join(name);
        if dir.exists() {
            std::fs::remove_dir_all(&dir).expect("remove the previous test directory");
        }
        std::fs::create_dir_all(&dir).expect("create the test directory");
        let vault = dir.join("vault.lvault");
        Self {
            dir,
            vault,
            transcript: Vec::new(),
        }
    }

    /// Run `lvault` with the given arguments and standard input, isolated from
    /// the real environment.
    fn run(&mut self, args: &[impl AsRef<OsStr>], stdin: &str) -> Output {
        let data = self.dir.join("data");
        let mut child = Command::new(env!("CARGO_BIN_EXE_lvault"))
            .args(args)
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
        // A command that exits without reading closes the pipe first.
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

    /// Run a command against this sandbox's vault with secrets on stdin.
    fn vault(&mut self, args: &[&str], stdin: &str) -> Output {
        let vault = self.vault.clone();
        let mut full: Vec<&OsStr> = vec![
            OsStr::new("--vault"),
            vault.as_os_str(),
            OsStr::new("--passphrase-stdin"),
        ];
        full.extend(args.iter().map(OsStr::new));
        self.run(&full, stdin)
    }

    fn init(&mut self) {
        let output = self.vault(
            &["init", "--kdf-profile", "minimum"],
            &lines(&[PASSPHRASE, PASSPHRASE]),
        );
        expect(&output, 0);
    }

    fn add_mail(&mut self) {
        let output = self.vault(
            &[
                "add",
                "Mail",
                "--username",
                USERNAME,
                "--url",
                URL,
                "--tag",
                "work",
                "--tag",
                "email",
                "--notes",
            ],
            &lines(&[PASSPHRASE, ENTRY_PASSWORD, ENTRY_PASSWORD, NOTES]),
        );
        expect(&output, 0);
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

/// Every byte of the vault and any sidecar, for plaintext checks.
fn vault_bytes(vault: &Path) -> Vec<u8> {
    let mut bytes = std::fs::read(vault).expect("read the vault file");
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut sidecar = vault.as_os_str().to_owned();
        sidecar.push(suffix);
        if let Ok(extra) = std::fs::read(Path::new(&sidecar)) {
            bytes.extend(extra);
        }
    }
    bytes
}

#[test]
fn credential_workflow_round_trips_without_plaintext_on_disk() {
    let mut sandbox = Sandbox::new("workflow");
    sandbox.init();

    let output = sandbox.vault(&["unlock"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert!(stdout(&output).contains("verified 0 entries"));
    assert!(stdout(&output).contains("keeps no session"));

    sandbox.add_mail();
    let output = sandbox.vault(
        &[
            "add",
            "--title",
            "Bank",
            "--generate",
            "--length",
            "32",
            "--favorite",
        ],
        &lines(&[PASSPHRASE]),
    );
    expect(&output, 0);
    assert!(stdout(&output).contains("Added entry"));

    // A duplicate title is a conflict and changes nothing.
    let output = sandbox.vault(&["add", "Mail"], &lines(&[PASSPHRASE, "x", "x"]));
    expect(&output, 4);

    let output = sandbox.vault(&["list"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    let listed: Vec<&str> = stdout(&output).lines().collect();
    assert_eq!(listed.len(), 2);
    assert!(listed[0].ends_with("  Bank *"), "{listed:?}");
    assert!(listed[1].ends_with("  Mail"), "{listed:?}");
    let mail_id = listed[1].split_whitespace().next().unwrap().to_owned();
    assert_eq!(mail_id.len(), 8);

    let output = sandbox.vault(&["list", "--tag", "work"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert_eq!(stdout(&output).lines().count(), 1);
    assert!(stdout(&output).contains("Mail"));
    let output = sandbox.vault(&["list", "--favorites"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert_eq!(stdout(&output).lines().count(), 1);
    assert!(stdout(&output).contains("Bank"));

    for query in ["MAIL.EXAMPLE", "synthetic-user", "EMAIL", "mail"] {
        let output = sandbox.vault(&["search", query], &lines(&[PASSPHRASE]));
        expect(&output, 0);
        assert_eq!(stdout(&output).lines().count(), 1, "{query}");
        assert!(stdout(&output).contains("Mail"), "{query}");
    }
    // Passwords and notes are never searched.
    let output = sandbox.vault(&["search", ENTRY_PASSWORD], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert!(stdout(&output).is_empty());

    let output = sandbox.vault(&["get", "mail"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    let shown = stdout(&output);
    assert!(shown.contains("title: Mail"));
    assert!(shown.contains(&format!("username: {USERNAME}")));
    assert!(shown.contains(&format!("url: {URL}")));
    assert!(shown.contains(&format!("notes: {NOTES}")));
    assert!(shown.contains("tags: email, work"));
    assert!(shown.contains("password: ********"));
    assert!(!shown.contains(ENTRY_PASSWORD));

    let output = sandbox.vault(&["get", &mail_id, "--show-password"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert!(stdout(&output).contains(&format!("password: {ENTRY_PASSWORD}")));

    let output = sandbox.vault(
        &["get", "Mail", "--field", "password"],
        &lines(&[PASSPHRASE]),
    );
    expect(&output, 0);
    assert_eq!(stdout(&output).trim_end(), ENTRY_PASSWORD);

    let output = sandbox.vault(
        &["get", "Bank", "--field", "password"],
        &lines(&[PASSPHRASE]),
    );
    expect(&output, 0);
    let generated = stdout(&output).trim_end().to_owned();
    assert_eq!(generated.len(), 32);

    let output = sandbox.vault(&["get", "Unknown"], &lines(&[PASSPHRASE]));
    expect(&output, 5);

    // Edit fields, the password, tags, and the favorite mark.
    const NEW_PASSWORD: &str = "synthetic-replacement-password-3";
    let output = sandbox.vault(
        &[
            "edit",
            &mail_id,
            "--username",
            "synthetic-renamed@example.test",
            "--password",
            "--tag",
            "personal",
            "--remove-tag",
            "work",
            "--favorite",
        ],
        &lines(&[PASSPHRASE, NEW_PASSWORD, NEW_PASSWORD]),
    );
    expect(&output, 0);
    assert!(stdout(&output).contains("Updated entry"));
    let output = sandbox.vault(&["get", "Mail", "--show-password"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    let shown = stdout(&output);
    assert!(shown.contains("username: synthetic-renamed@example.test"));
    assert!(shown.contains(&format!("password: {NEW_PASSWORD}")));
    assert!(shown.contains("tags: email, personal"));
    assert!(shown.contains("favorite: yes"));
    assert!(shown.contains(&format!("notes: {NOTES}")));

    // Renaming onto an existing title conflicts.
    let output = sandbox.vault(&["edit", "Mail", "--title", "Bank"], &lines(&[PASSPHRASE]));
    expect(&output, 4);
    let output = sandbox.vault(&["edit", "Mail", "--clear-notes"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    let output = sandbox.vault(&["get", "Mail", "--field", "notes"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert_eq!(stdout(&output).trim_end(), "");
    let output = sandbox.vault(&["edit", "Nothing", "--favorite"], &lines(&[PASSPHRASE]));
    expect(&output, 5);

    // Removal needs --yes with --passphrase-stdin, checked before unlocking.
    let output = sandbox.vault(&["remove", "Bank"], "");
    expect(&output, 2);
    let output = sandbox.vault(&["remove", "Bank", "--yes"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert!(stdout(&output).contains("to the trash"));
    // A trashed entry no longer matches ordinary selectors.
    let output = sandbox.vault(&["remove", "Bank", "--yes"], &lines(&[PASSPHRASE]));
    expect(&output, 5);

    let output = sandbox.vault(&["list"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert_eq!(stdout(&output).lines().count(), 1);

    // The trashed entry keeps its record until the trash is emptied.
    let output = sandbox.vault(&["status"], "");
    expect(&output, 0);
    assert!(stdout(&output).contains("records: 2"));
    let output = sandbox.vault(&["empty-trash", "--yes"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    let output = sandbox.vault(&["status"], "");
    expect(&output, 0);
    assert!(stdout(&output).contains("records: 1"));

    let bytes = vault_bytes(&sandbox.vault);
    for secret in [
        PASSPHRASE,
        ENTRY_PASSWORD,
        NEW_PASSWORD,
        NOTES,
        USERNAME,
        "synthetic-renamed",
        URL,
        "Mail",
        "personal",
        generated.as_str(),
    ] {
        assert!(!contains(&bytes, secret), "vault file contains {secret}");
    }
    assert!(!contains(&sandbox.transcript, PASSPHRASE));
}

#[test]
fn wrong_passphrase_exits_3_without_changes() {
    let mut sandbox = Sandbox::new("wrong-passphrase");
    sandbox.init();
    let before = std::fs::read(&sandbox.vault).unwrap();
    const WRONG: &str = "synthetic-wrong-passphrase";
    for args in [
        &["unlock"][..],
        &["list"],
        &["get", "Mail"],
        &["rotate-key"],
    ] {
        let output = sandbox.vault(args, &lines(&[WRONG]));
        expect(&output, 3);
        assert!(stderr(&output).contains("could not unlock"));
    }
    let output = sandbox.vault(&["add", "Mail"], &lines(&[WRONG, "x", "x"]));
    expect(&output, 3);
    let output = sandbox.vault(&["change-password"], &lines(&[WRONG, "n", "n"]));
    expect(&output, 3);
    assert_eq!(std::fs::read(&sandbox.vault).unwrap(), before);
    assert!(!contains(&sandbox.transcript, WRONG));
}

#[test]
fn missing_vault_exits_5() {
    let mut sandbox = Sandbox::new("missing");
    for args in [
        &["unlock"][..],
        &["status"],
        &["add", "Mail"],
        &["get", "Mail"],
        &["list"],
        &["search", "mail"],
        &["edit", "Mail", "--favorite"],
        &["remove", "Mail", "--yes"],
        &["backup", "copy.lvault"],
        &["change-password"],
        &["rotate-key"],
        &["doctor"],
    ] {
        // status and doctor read no secret, so they get no input lines.
        let input = if matches!(args[0], "status" | "doctor") {
            String::new()
        } else {
            lines(&[PASSPHRASE, "x", "x"])
        };
        let output = sandbox.vault(args, &input);
        expect(&output, 5);
    }
    let output = sandbox.vault(&["status"], "");
    assert!(stdout(&output).contains("exists: no"));
    assert!(!sandbox.vault.exists());
}

#[test]
fn init_refuses_existing_vaults_and_bad_input() {
    let mut sandbox = Sandbox::new("init");

    // A mismatched confirmation creates nothing.
    let output = sandbox.vault(
        &["init", "--kdf-profile", "minimum"],
        &lines(&[PASSPHRASE, "synthetic-different"]),
    );
    expect(&output, 2);
    assert!(stderr(&output).contains("do not match"));
    assert!(!stderr(&output).contains("Unsupported arguments"));
    assert!(!sandbox.vault.exists());

    // Standard input that ends early is a usage error.
    let output = sandbox.vault(&["init", "--kdf-profile", "minimum"], &lines(&[PASSPHRASE]));
    expect(&output, 2);
    assert!(!sandbox.vault.exists());

    // An empty or over-long passphrase is invalid input.
    let output = sandbox.vault(&["init", "--kdf-profile", "minimum"], &lines(&["", ""]));
    expect(&output, 2);
    assert!(stderr(&output).contains("1 to 1024 bytes"));
    assert!(!sandbox.vault.exists());
    let long = "s".repeat(1025);
    let output = sandbox.vault(
        &["init", "--kdf-profile", "minimum"],
        &lines(&[&long, &long]),
    );
    expect(&output, 2);
    assert!(!sandbox.vault.exists());
    let limit = "s".repeat(1024);
    let mut edge = Sandbox::new("init-1024");
    let output = edge.vault(
        &["init", "--kdf-profile", "minimum"],
        &lines(&[&limit, &limit]),
    );
    expect(&output, 0);

    sandbox.init();
    let before = std::fs::read(&sandbox.vault).unwrap();
    let output = sandbox.vault(
        &["init", "--kdf-profile", "minimum"],
        &lines(&[PASSPHRASE, PASSPHRASE]),
    );
    expect(&output, 4);
    assert_eq!(std::fs::read(&sandbox.vault).unwrap(), before);

    // The test-only profile is announced.
    let mut fresh = Sandbox::new("init-warning");
    let output = fresh.vault(
        &["init", "--kdf-profile", "minimum"],
        &lines(&[PASSPHRASE, PASSPHRASE]),
    );
    expect(&output, 0);
    assert!(stderr(&output).contains("for automated tests only"));
}

#[test]
fn init_creates_missing_parent_directories() {
    let mut sandbox = Sandbox::new("init-parents");
    sandbox.vault = sandbox.dir.join("nested").join("deeper").join("v.lvault");
    sandbox.init();
    assert!(sandbox.vault.is_file());
}

#[test]
fn without_stdin_mode_a_non_terminal_never_prompts() {
    let mut sandbox = Sandbox::new("no-terminal");
    let vault = sandbox.vault.clone();
    let output = sandbox.run(
        &[OsStr::new("--vault"), vault.as_os_str(), OsStr::new("init")],
        &lines(&[PASSPHRASE, PASSPHRASE]),
    );
    expect(&output, 2);
    assert!(stderr(&output).contains("--passphrase-stdin"));
    assert!(!vault.exists());
}

#[test]
fn usage_errors_exit_2_without_echoing_input() {
    let mut sandbox = Sandbox::new("usage");
    const SECRET: &str = "synthetic-argument-secret";
    let cases: &[&[&str]] = &[
        &["init", "--passphrase", SECRET],
        &["init", "--kdf-profile", SECRET],
        &["unlock", SECRET],
        &["add"],
        &["add", "--title", "A", "B"],
        &["add", "T", "--length", "12"],
        &["add", "T", "--generate", "--length", "7"],
        &["add", "T", "--password", SECRET],
        &["add", "T", "--tag", ""],
        &["get"],
        &["get", "Mail", "--field", SECRET],
        &["get", "Mail", "--field", "password", "--show-password"],
        &["list", SECRET],
        &["search"],
        &["search", ""],
        &["edit", "Mail"],
        &["edit", "Mail", "--password", "--generate"],
        &["edit", "Mail", "--favorite", "--no-favorite"],
        &["remove"],
        &["generate", "--length", "7"],
        &["generate", "--length", "129"],
        &["generate", "--length", SECRET],
        &[
            "generate",
            "--no-lowercase",
            "--no-uppercase",
            "--no-digits",
            "--no-symbols",
        ],
        &["backup"],
        &["status", "--yes"],
        &["doctor", SECRET],
        &["version", SECRET],
        &["lock", "--title", SECRET],
        &[SECRET],
        &["help", SECRET],
        &["init", "--help", SECRET],
    ];
    for args in cases {
        let output = sandbox.vault(args, "");
        expect(&output, 2);
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(stderr(&output).contains("lvault --help"), "{args:?}");
    }
    assert!(!contains(&sandbox.transcript, SECRET));
    assert!(!sandbox.vault.exists());
}

#[test]
fn every_command_has_help() {
    let mut sandbox = Sandbox::new("help");
    let commands = [
        "init",
        "unlock",
        "lock",
        "status",
        "add",
        "get",
        "list",
        "search",
        "edit",
        "remove",
        "trash",
        "untrash",
        "empty-trash",
        "history",
        "duplicates",
        "generate",
        "backup",
        "export",
        "verify-package",
        "restore",
        "change-password",
        "rotate-key",
        "config",
        "doctor",
        "completions",
        "version",
    ];
    let main = sandbox.run(&["--help"], "");
    for command in commands {
        assert!(
            stdout(&main).contains(&format!("  {command} ")),
            "{command} in main help"
        );
        let output = sandbox.run(&[command, "--help"], "");
        expect(&output, 0);
        assert!(
            stdout(&output).contains(&format!("Usage: lvault {command}")),
            "{command}"
        );
        assert!(stdout(&output).contains("Exit codes"));
        assert!(!stdout(&output).contains("kdf-profile"));
        let short = sandbox.run(&[command, "-h"], "");
        assert_eq!(short.stdout, output.stdout);
        let via_help = sandbox.run(&["help", command], "");
        expect(&via_help, 0);
        assert_eq!(via_help.stdout, output.stdout);
    }
    let output = sandbox.run(&["help"], "");
    expect(&output, 0);
    assert_eq!(output.stdout, main.stdout);
    let config = sandbox.run(&["config", "--help"], "");
    assert!(stdout(&config).contains("symbolic link at that path is\nreplaced by a regular file"));
    assert!(stdout(&main).contains("Commands that read no secret"));
    assert!(!stdout(&main).contains("kdf-profile"));
}

#[test]
fn generate_needs_no_vault() {
    let mut sandbox = Sandbox::new("generate");
    let output = sandbox.run(&["generate"], "");
    expect(&output, 0);
    let first = stdout(&output).trim_end().to_owned();
    assert_eq!(first.len(), 24);
    assert!(first.bytes().any(|b| b.is_ascii_lowercase()));
    assert!(first.bytes().any(|b| b.is_ascii_uppercase()));
    assert!(first.bytes().any(|b| b.is_ascii_digit()));
    assert!(first.bytes().any(|b| b.is_ascii_punctuation()));
    let second = sandbox.run(&["generate"], "");
    assert_ne!(stdout(&second).trim_end(), first);

    for length in ["8", "128"] {
        let output = sandbox.run(&["generate", "--length", length], "");
        expect(&output, 0);
        assert_eq!(stdout(&output).trim_end().len(), length.parse().unwrap());
    }
    let output = sandbox.run(
        &["generate", "--length=40", "--no-symbols", "--no-uppercase"],
        "",
    );
    expect(&output, 0);
    let password = stdout(&output).trim_end();
    assert_eq!(password.len(), 40);
    assert!(
        password
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    );
    let output = sandbox.run(
        &[
            "generate",
            "--no-lowercase",
            "--no-uppercase",
            "--no-symbols",
        ],
        "",
    );
    expect(&output, 0);
    assert!(
        stdout(&output)
            .trim_end()
            .bytes()
            .all(|b| b.is_ascii_digit())
    );
    assert!(!sandbox.vault.exists());
}

#[test]
fn lock_version_and_config_need_no_passphrase() {
    let mut sandbox = Sandbox::new("info");
    let output = sandbox.run(&["lock"], "");
    expect(&output, 0);
    assert!(stdout(&output).contains("nothing to lock"));

    let output = sandbox.run(&["version"], "");
    expect(&output, 0);
    assert_eq!(
        stdout(&output).trim_end(),
        concat!("lvault ", env!("CARGO_PKG_VERSION"))
    );

    let vault = sandbox.vault.clone();
    let output = sandbox.run(
        &[
            OsStr::new("config"),
            OsStr::new("--vault"),
            vault.as_os_str(),
        ],
        "",
    );
    expect(&output, 0);
    assert!(stdout(&output).contains(&format!("vault: {}", vault.display())));
    assert!(stdout(&output).contains("vault source: --vault option"));
    assert!(stdout(&output).contains("hidden terminal prompt"));

    let output = sandbox.run(&["--passphrase-stdin", "config"], "");
    expect(&output, 0);
    assert!(stdout(&output).contains("vault source: platform default"));
    assert!(stdout(&output).contains("standard input"));
    let data = sandbox.dir.join("data");
    let expected = if cfg!(windows) {
        data.join("LorexisVault").join("vault.lvault")
    } else if cfg!(target_os = "macos") {
        data.join("Library")
            .join("Application Support")
            .join("LorexisVault")
            .join("vault.lvault")
    } else {
        data.join("lorexisvault").join("vault.lvault")
    };
    assert!(
        stdout(&output).contains(&format!("vault: {}", expected.display())),
        "{}",
        stdout(&output)
    );

    let output = Command::new(env!("CARGO_BIN_EXE_lvault"))
        .arg("config")
        .env("LVAULT_VAULT", &vault)
        .env("LVAULT_CONFIG", sandbox.dir.join("absent-config"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    expect(&output, 0);
    assert!(stdout(&output).contains("LVAULT_VAULT environment variable"));
    assert!(stdout(&output).contains(&format!("vault: {}", vault.display())));

    // A relative LVAULT_CONFIG is refused, never resolved against the
    // working directory.
    let output = Command::new(env!("CARGO_BIN_EXE_lvault"))
        .args(["config", "path"])
        .env("LVAULT_CONFIG", "relative-config")
        .current_dir(&sandbox.dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    expect(&output, 2);
    assert!(stderr(&output).contains("LVAULT_CONFIG must be an absolute path"));
    assert!(!sandbox.dir.join("relative-config").exists());
}

#[test]
fn status_reads_public_header_without_a_passphrase() {
    let mut sandbox = Sandbox::new("status");
    sandbox.init();
    sandbox.add_mail();
    let output = sandbox.vault(&["status"], "");
    expect(&output, 0);
    let shown = stdout(&output);
    assert!(shown.contains("exists: yes"));
    assert!(shown.contains("format version: 1"));
    assert!(shown.contains("key generation: 1"));
    assert!(shown.contains("records: 1"));

    std::fs::write(sandbox.dir.join("not-a-vault"), b"synthetic plain text").unwrap();
    let path = sandbox.dir.join("not-a-vault");
    let output = sandbox.run(
        &[
            OsStr::new("status"),
            OsStr::new("--vault"),
            path.as_os_str(),
        ],
        "",
    );
    expect(&output, 1);
}

#[test]
fn backup_writes_a_verified_copy_and_never_overwrites() {
    let mut sandbox = Sandbox::new("backup");
    sandbox.init();
    sandbox.add_mail();
    let copy = sandbox.dir.join("copy.lvault");
    let copy_arg = copy.to_str().unwrap().to_owned();

    let output = sandbox.vault(&["backup", &copy_arg], &lines(&["synthetic-wrong"]));
    expect(&output, 3);
    assert!(!copy.exists());

    let output = sandbox.vault(&["backup", &copy_arg], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert!(stdout(&output).contains("verified it by unlocking (1 entries)"));
    let before = std::fs::read(&copy).unwrap();

    let output = sandbox.vault(&["backup", &copy_arg], &lines(&[PASSPHRASE]));
    expect(&output, 4);
    assert_eq!(std::fs::read(&copy).unwrap(), before);

    // The copy is a working vault with the same passphrase and contents.
    let output = sandbox.run(
        &[
            OsStr::new("--vault"),
            copy.as_os_str(),
            OsStr::new("--passphrase-stdin"),
            OsStr::new("get"),
            OsStr::new("Mail"),
            OsStr::new("--field"),
            OsStr::new("password"),
        ],
        &lines(&[PASSPHRASE]),
    );
    expect(&output, 0);
    assert_eq!(stdout(&output).trim_end(), ENTRY_PASSWORD);
    assert!(!contains(&before, ENTRY_PASSWORD));
    assert!(!contains(&before, NOTES));
}

#[test]
fn change_password_replaces_the_passphrase() {
    let mut sandbox = Sandbox::new("change-password");
    sandbox.init();
    sandbox.add_mail();
    const NEW: &str = "synthetic-new-vault-passphrase";

    let before = std::fs::read(&sandbox.vault).unwrap();
    let output = sandbox.vault(
        &["change-password", "--kdf-profile", "minimum"],
        &lines(&[PASSPHRASE, NEW, "synthetic-mismatch"]),
    );
    expect(&output, 2);
    assert_eq!(std::fs::read(&sandbox.vault).unwrap(), before);

    let output = sandbox.vault(
        &["change-password", "--kdf-profile", "minimum"],
        &lines(&[PASSPHRASE, NEW, NEW]),
    );
    expect(&output, 0);
    assert!(stdout(&output).contains("Changed the vault passphrase"));

    let output = sandbox.vault(&["unlock"], &lines(&[PASSPHRASE]));
    expect(&output, 3);
    let output = sandbox.vault(&["get", "Mail", "--field", "password"], &lines(&[NEW]));
    expect(&output, 0);
    assert_eq!(stdout(&output).trim_end(), ENTRY_PASSWORD);
    assert!(!contains(&sandbox.transcript, NEW));
    assert!(!contains(&vault_bytes(&sandbox.vault), NEW));
}

#[test]
fn rotate_key_advances_the_generation_and_keeps_entries() {
    let mut sandbox = Sandbox::new("rotate");
    sandbox.init();
    sandbox.add_mail();
    let output = sandbox.vault(&["rotate-key"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert!(stdout(&output).contains("generation 2"));
    let output = sandbox.vault(&["status"], "");
    assert!(stdout(&output).contains("key generation: 2"));
    let output = sandbox.vault(&["get", "Mail", "--field", "notes"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert_eq!(stdout(&output).trim_end(), NOTES);
}

#[test]
fn doctor_checks_the_file_without_a_passphrase() {
    let mut sandbox = Sandbox::new("doctor");
    sandbox.init();
    let output = sandbox.vault(&["doctor"], "");
    expect(&output, 0);
    let shown = stdout(&output);
    assert!(shown.contains("ok: vault file exists"));
    assert!(shown.contains("ok: no journal sidecars"));
    assert!(shown.contains("ok: v1 schema and structure verified"));

    let mut wal = sandbox.vault.as_os_str().to_owned();
    wal.push("-wal");
    std::fs::write(Path::new(&wal), b"").unwrap();
    let output = sandbox.vault(&["doctor"], "");
    expect(&output, 1);
    assert!(stdout(&output).contains("error: unexpected -wal sidecar"));
    std::fs::remove_file(Path::new(&wal)).unwrap();

    let other = sandbox.dir.join("plain.txt");
    std::fs::write(&other, vec![b'x'; 4096]).unwrap();
    let output = sandbox.run(
        &[
            OsStr::new("doctor"),
            OsStr::new("--vault"),
            other.as_os_str(),
        ],
        "",
    );
    expect(&output, 1);
    assert!(stdout(&output).contains("error: the file is not a LorexisVault vault"));
}

const RECOVERY: &str = "synthetic recovery passphrase 5e8a";

#[test]
fn export_verify_and_restore_round_trip_through_the_cli() {
    let mut sandbox = Sandbox::new("export-restore");
    sandbox.init();
    sandbox.add_mail();
    let package = sandbox.dir.join("vault.age");
    let package_arg = package.to_str().unwrap().to_owned();
    let restored = sandbox.dir.join("restored.lvault");
    let restored_arg = restored.to_str().unwrap().to_owned();

    // A mismatched recovery confirmation writes nothing.
    let output = sandbox.vault(
        &["export", &package_arg],
        &lines(&[PASSPHRASE, RECOVERY, "synthetic-different"]),
    );
    expect(&output, 2);
    assert!(!package.exists());
    // An empty new recovery passphrase is invalid input.
    let output = sandbox.vault(&["export", &package_arg], &lines(&[PASSPHRASE, "", ""]));
    expect(&output, 2);
    assert!(!package.exists());

    let output = sandbox.vault(
        &["export", &package_arg],
        &lines(&[PASSPHRASE, RECOVERY, RECOVERY]),
    );
    expect(&output, 0);
    let bytes = std::fs::read(&package).unwrap();
    assert!(bytes.starts_with(b"age-encryption.org/v1\n-> scrypt "));
    for secret in [PASSPHRASE, RECOVERY, ENTRY_PASSWORD, NOTES, USERNAME] {
        assert!(!contains(&bytes, secret), "package leaks a secret");
    }

    // Exporting again never replaces the package.
    let output = sandbox.vault(
        &["export", &package_arg],
        &lines(&[PASSPHRASE, RECOVERY, RECOVERY]),
    );
    expect(&output, 4);
    assert_eq!(std::fs::read(&package).unwrap(), bytes);

    let output = sandbox.run(
        &["--passphrase-stdin", "verify-package", &package_arg],
        &lines(&[RECOVERY, PASSPHRASE]),
    );
    expect(&output, 0);
    let output = sandbox.run(
        &["--passphrase-stdin", "verify-package", &package_arg],
        &lines(&["synthetic-wrong-recovery", PASSPHRASE]),
    );
    expect(&output, 3);
    // A malformed (empty or over-long) recovery passphrase is invalid input,
    // while a well-formed wrong one stays an authentication failure.
    let long_recovery = "r".repeat(1025);
    for malformed in ["", long_recovery.as_str()] {
        let output = sandbox.run(
            &["--passphrase-stdin", "verify-package", &package_arg],
            &lines(&[malformed, PASSPHRASE]),
        );
        expect(&output, 2);
        let output = sandbox.run(
            &[
                "--passphrase-stdin",
                "restore",
                &package_arg,
                &restored_arg,
                "--kdf-profile",
                "minimum",
            ],
            &lines(&[malformed, PASSPHRASE]),
        );
        expect(&output, 2);
        assert!(!restored.exists());
    }

    let output = sandbox.run(
        &[
            "--passphrase-stdin",
            "restore",
            &package_arg,
            &restored_arg,
            "--kdf-profile",
            "minimum",
        ],
        &lines(&[RECOVERY, PASSPHRASE]),
    );
    expect(&output, 0);
    assert!(stdout(&output).contains("Restored 1 records"));

    // Restoring onto an existing vault exits 4 and leaves it unchanged.
    let before = std::fs::read(&restored).unwrap();
    let output = sandbox.run(
        &["--passphrase-stdin", "restore", &package_arg, &restored_arg],
        &lines(&[RECOVERY, PASSPHRASE]),
    );
    expect(&output, 4);
    assert_eq!(std::fs::read(&restored).unwrap(), before);

    let output = sandbox.run(
        &[
            OsStr::new("--vault"),
            restored.as_os_str(),
            OsStr::new("--passphrase-stdin"),
            OsStr::new("get"),
            OsStr::new("Mail"),
            OsStr::new("--field"),
            OsStr::new("password"),
        ],
        &lines(&[PASSPHRASE]),
    );
    expect(&output, 0);
    assert_eq!(stdout(&output).trim_end(), ENTRY_PASSWORD);

    let missing = sandbox.dir.join("missing.age");
    let output = sandbox.run(
        &[
            OsStr::new("--passphrase-stdin"),
            OsStr::new("verify-package"),
            missing.as_os_str(),
        ],
        "",
    );
    expect(&output, 5);
    assert!(!contains(&sandbox.transcript, PASSPHRASE));
    assert!(!contains(&sandbox.transcript, RECOVERY));
}

#[test]
fn stored_values_cannot_emit_terminal_sequences() {
    let mut sandbox = Sandbox::new("escapes");
    sandbox.init();
    let output = sandbox.vault(
        &["add", "Tricky", "--username", "u\u{1b}[2Jser", "--notes"],
        &lines(&[
            PASSPHRASE,
            ENTRY_PASSWORD,
            ENTRY_PASSWORD,
            "note\u{1b}]0;title\u{7}",
        ]),
    );
    expect(&output, 0);
    for (field, shown) in [
        ("username", "u\\u{1b}[2Jser"),
        ("notes", "note\\u{1b}]0;title\\u{7}"),
    ] {
        let output = sandbox.vault(&["get", "Tricky", "--field", field], &lines(&[PASSPHRASE]));
        expect(&output, 0);
        assert!(!output.stdout.contains(&0x1b), "{field}");
        assert_eq!(stdout(&output).trim_end(), shown);
    }
}

#[test]
fn paths_are_printed_escaped_and_invisible_characters_refused_in_config() {
    let mut sandbox = Sandbox::new("path-escapes");
    // A bidirectional override is a legal file name character on every
    // platform, so a path can carry it.
    let tricky = sandbox.dir.join("a\u{202e}b.lvault");
    let output = sandbox.run(
        &[
            OsStr::new("--vault"),
            tricky.as_os_str(),
            OsStr::new("status"),
        ],
        "",
    );
    expect(&output, 5);
    assert!(
        stdout(&output).contains("a\\u{202e}b.lvault"),
        "{}",
        stdout(&output)
    );
    assert!(!stdout(&output).contains('\u{202e}'));

    let output = sandbox.run(
        &[
            OsStr::new("--vault"),
            tricky.as_os_str(),
            OsStr::new("--passphrase-stdin"),
            OsStr::new("init"),
            OsStr::new("--kdf-profile"),
            OsStr::new("minimum"),
        ],
        &lines(&[PASSPHRASE, PASSPHRASE]),
    );
    expect(&output, 0);
    assert!(stdout(&output).contains("a\\u{202e}b.lvault"));
    assert!(!stdout(&output).contains('\u{202e}'));

    let output = sandbox.run(
        &[
            OsStr::new("config"),
            OsStr::new("set"),
            OsStr::new("vault"),
            tricky.as_os_str(),
        ],
        "",
    );
    expect(&output, 2);
    assert!(stderr(&output).contains("invisible format character"));
    assert!(!stderr(&output).contains('\u{202e}'));
}

#[test]
fn sidecar_like_destinations_exit_2_without_writing() {
    let mut sandbox = Sandbox::new("reserved");
    sandbox.init();
    for name in [
        "vault.lvault-journal",
        "vault.lvault-journal.",
        "vault.lvault-wal ",
    ] {
        let target = sandbox.dir.join(name);
        let output = sandbox.vault(&["backup", target.to_str().unwrap()], &lines(&[PASSPHRASE]));
        expect(&output, 2);
        assert!(
            stderr(&output).contains("the destination name is reserved"),
            "{}",
            stderr(&output)
        );
    }
    let output = sandbox.vault(&["list"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    let mut names: Vec<_> = std::fs::read_dir(&sandbox.dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names.retain(|name| name != "data");
    assert_eq!(names, ["vault.lvault"]);
}

#[test]
fn unread_standard_input_lines_exit_2_before_any_change() {
    const EXTRA: &str = "synthetic-extra-line";
    let mut sandbox = Sandbox::new("extra-stdin");
    sandbox.init();
    sandbox.add_mail();
    let package = sandbox.dir.join("vault.age");
    let package_arg = package.to_str().unwrap().to_owned();
    let output = sandbox.vault(
        &["export", &package_arg],
        &lines(&[PASSPHRASE, RECOVERY, RECOVERY]),
    );
    expect(&output, 0);

    let copy = sandbox.dir.join("copy.lvault");
    let copy_arg = copy.to_str().unwrap().to_owned();
    let second_package = sandbox.dir.join("second.age");
    let second_arg = second_package.to_str().unwrap().to_owned();
    let restored = sandbox.dir.join("restored.lvault");
    let restored_arg = restored.to_str().unwrap().to_owned();
    const NEW: &str = "synthetic-new-passphrase-x";

    let before = vault_bytes(&sandbox.vault);
    let cases: &[(&[&str], &[&str])] = &[
        (&["unlock"], &[PASSPHRASE, EXTRA]),
        (&["list"], &[PASSPHRASE, EXTRA]),
        (
            &["get", "Mail", "--field", "password"],
            &[PASSPHRASE, EXTRA],
        ),
        (&["get", "Mail"], &[PASSPHRASE, EXTRA]),
        (&["search", "mail"], &[PASSPHRASE, EXTRA]),
        // A notes line without --notes is the realistic mistake.
        (
            &["add", "New"],
            &[PASSPHRASE, ENTRY_PASSWORD, ENTRY_PASSWORD, EXTRA],
        ),
        (&["add", "New", "--generate"], &[PASSPHRASE, EXTRA]),
        (&["edit", "Mail", "--favorite"], &[PASSPHRASE, EXTRA]),
        (
            &["edit", "Mail", "--password"],
            &[PASSPHRASE, ENTRY_PASSWORD, ENTRY_PASSWORD, EXTRA],
        ),
        (&["remove", "Mail", "--yes"], &[PASSPHRASE, EXTRA]),
        (
            &["remove", "Mail", "--purge", "--yes"],
            &[PASSPHRASE, EXTRA],
        ),
        (&["trash"], &[PASSPHRASE, EXTRA]),
        (&["untrash", "Mail"], &[PASSPHRASE, EXTRA]),
        (&["empty-trash", "--yes"], &[PASSPHRASE, EXTRA]),
        (&["history", "Mail"], &[PASSPHRASE, EXTRA]),
        (
            &["history", "Mail", "--clear", "--yes"],
            &[PASSPHRASE, EXTRA],
        ),
        (&["duplicates"], &[PASSPHRASE, EXTRA]),
        (
            &["add", "New", "--field-set", "pin", "--hidden"],
            &[PASSPHRASE, ENTRY_PASSWORD, ENTRY_PASSWORD, "1234", EXTRA],
        ),
        (
            &["edit", "Mail", "--field-set", "pin"],
            &[PASSPHRASE, "1234", EXTRA],
        ),
        (
            &["edit", "Mail", "--category", "Work"],
            &[PASSPHRASE, EXTRA],
        ),
        (&["backup", &copy_arg], &[PASSPHRASE, EXTRA]),
        (
            &["export", &second_arg],
            &[PASSPHRASE, RECOVERY, RECOVERY, EXTRA],
        ),
        (
            &["change-password", "--kdf-profile", "minimum"],
            &[PASSPHRASE, NEW, NEW, EXTRA],
        ),
        (&["rotate-key"], &[PASSPHRASE, EXTRA]),
        (
            &["verify-package", &package_arg],
            &[RECOVERY, PASSPHRASE, EXTRA],
        ),
        (
            &[
                "restore",
                &package_arg,
                &restored_arg,
                "--kdf-profile",
                "minimum",
            ],
            &[RECOVERY, PASSPHRASE, EXTRA],
        ),
    ];
    for (args, input) in cases {
        let output = sandbox.vault(args, &lines(input));
        expect(&output, 2);
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(stderr(&output).contains("more lines than this command reads"));
        assert_eq!(vault_bytes(&sandbox.vault), before, "{args:?}");
    }
    assert!(!copy.exists());
    assert!(!second_package.exists());
    assert!(!restored.exists());
    assert!(!contains(&sandbox.transcript, EXTRA));
    assert!(!contains(&sandbox.transcript, ENTRY_PASSWORD));

    // A fresh vault is not created when init gets an extra line.
    let mut fresh = Sandbox::new("extra-stdin-init");
    let output = fresh.vault(
        &["init", "--kdf-profile", "minimum"],
        &lines(&[PASSPHRASE, PASSPHRASE, EXTRA]),
    );
    expect(&output, 2);
    assert!(!fresh.vault.exists());

    // Trailing empty lines are accepted.
    let output = sandbox.vault(&["list"], &format!("{PASSPHRASE}\n\n\r\n"));
    expect(&output, 0);
    assert!(stdout(&output).contains("Mail"));
}

#[test]
fn commands_without_prompts_refuse_stray_standard_input() {
    const STRAY: &str = "synthetic-stray-line";
    let mut sandbox = Sandbox::new("stray-stdin");
    sandbox.init();
    let cases: &[&[&str]] = &[
        &["generate"],
        &["status"],
        &["config"],
        &["config", "set", "generate.length", "40"],
        &["doctor"],
        &["lock"],
        &["version"],
        &["completions", "bash"],
    ];
    for args in cases {
        let output = sandbox.vault(args, &lines(&[STRAY]));
        expect(&output, 2);
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(stderr(&output).contains("more lines than this command reads"));
        // Empty lines are still accepted.
        let output = sandbox.vault(args, "\n");
        assert_ne!(output.status.code(), Some(2), "{args:?}");
        if args.len() == 4 {
            let output = sandbox.run(&["config", "unset", "generate.length"], "");
            expect(&output, 0);
        }
    }
    assert!(!contains(&sandbox.transcript, STRAY));
}

#[test]
fn favorites_and_tags_filter_listings() {
    let mut sandbox = Sandbox::new("favorites-tags");
    sandbox.init();
    sandbox.add_mail();
    let output = sandbox.vault(
        &[
            "add",
            "Bank",
            "--favorite",
            "--tag",
            "finance",
            "--generate",
        ],
        &lines(&[PASSPHRASE]),
    );
    expect(&output, 0);
    let output = sandbox.vault(&["add", "Forum"], &lines(&[PASSPHRASE, "", ""]));
    expect(&output, 0);

    let list = |sandbox: &mut Sandbox, args: &[&str]| -> Vec<String> {
        let mut full = vec!["list"];
        full.extend_from_slice(args);
        let output = sandbox.vault(&full, &lines(&[PASSPHRASE]));
        expect(&output, 0);
        stdout(&output)
            .lines()
            .map(|line| line.split_once("  ").unwrap().1.to_owned())
            .collect()
    };

    assert_eq!(list(&mut sandbox, &[]), ["Bank *", "Forum", "Mail"]);
    assert_eq!(list(&mut sandbox, &["--favorites"]), ["Bank *"]);
    assert_eq!(list(&mut sandbox, &["--tag", "finance"]), ["Bank *"]);
    assert_eq!(list(&mut sandbox, &["--tag", "work"]), ["Mail"]);
    assert!(list(&mut sandbox, &["--tag", "work", "--favorites"]).is_empty());
    assert!(list(&mut sandbox, &["--tag", "absent"]).is_empty());

    // edit --favorite stars an entry and --no-favorite clears the star.
    let output = sandbox.vault(&["edit", "Mail", "--favorite"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert_eq!(list(&mut sandbox, &[]), ["Bank *", "Forum", "Mail *"]);
    assert_eq!(
        list(&mut sandbox, &["--tag", "work", "--favorites"]),
        ["Mail *"]
    );
    let output = sandbox.vault(&["edit", "Bank", "--no-favorite"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert_eq!(list(&mut sandbox, &["--favorites"]), ["Mail *"]);
    let output = sandbox.vault(&["get", "Bank"], &lines(&[PASSPHRASE]));
    assert!(stdout(&output).contains("favorite: no"));

    // Tags added, removed, and cleared by edit drive the filter and search.
    let output = sandbox.vault(
        &["edit", "Forum", "--tag", "hobby", "--tag", "social"],
        &lines(&[PASSPHRASE]),
    );
    expect(&output, 0);
    assert_eq!(list(&mut sandbox, &["--tag", "hobby"]), ["Forum"]);
    let output = sandbox.vault(&["search", "SOCIAL"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert!(stdout(&output).trim_end().ends_with("  Forum"));
    assert_eq!(stdout(&output).lines().count(), 1);
    let output = sandbox.vault(
        &["edit", "Forum", "--remove-tag", "hobby"],
        &lines(&[PASSPHRASE]),
    );
    expect(&output, 0);
    assert!(list(&mut sandbox, &["--tag", "hobby"]).is_empty());
    assert_eq!(list(&mut sandbox, &["--tag", "social"]), ["Forum"]);
    let output = sandbox.vault(&["edit", "Forum", "--clear-tags"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert!(list(&mut sandbox, &["--tag", "social"]).is_empty());
    let output = sandbox.vault(&["get", "Forum"], &lines(&[PASSPHRASE]));
    assert!(stdout(&output).contains("tags: \n") || stdout(&output).contains("tags: \r\n"));
}

#[test]
fn search_never_matches_or_prints_secret_fields() {
    const SECRET_PASSWORD: &str = "synthetic-pw-uniquetoken-7Kq";
    const SECRET_NOTES: &str = "synthetic-notes-hiddenword-Lm2";
    let mut sandbox = Sandbox::new("search-secrets");
    sandbox.init();
    let output = sandbox.vault(
        &[
            "add",
            "Portal",
            "--username",
            "synthetic-portal-user",
            "--url",
            "https://portal.example.test",
            "--tag",
            "intranet",
            "--notes",
        ],
        &lines(&[PASSPHRASE, SECRET_PASSWORD, SECRET_PASSWORD, SECRET_NOTES]),
    );
    expect(&output, 0);

    // The password and notes, whole or in part, never match.
    for query in [
        SECRET_PASSWORD,
        "uniquetoken",
        "7kq",
        SECRET_NOTES,
        "hiddenword",
        "LM2",
    ] {
        let output = sandbox.vault(&["search", query], &lines(&[PASSPHRASE]));
        expect(&output, 0);
        assert!(output.stdout.is_empty(), "{query} matched a secret field");
    }

    // Matches on visible fields show only the short id and the title.
    for query in [
        "portal",
        "synthetic-portal-user",
        "EXAMPLE.TEST",
        "intranet",
    ] {
        let output = sandbox.vault(&["search", query], &lines(&[PASSPHRASE]));
        expect(&output, 0);
        let shown = stdout(&output);
        assert_eq!(shown.lines().count(), 1, "{query}");
        let (id, title) = shown.trim_end().split_once("  ").unwrap();
        assert_eq!(id.len(), 8);
        assert_eq!(title, "Portal");
        assert!(!shown.contains("synthetic-portal-user") || query == "synthetic-portal-user");
        assert!(!shown.contains("https://"));
    }
    for secret in [SECRET_PASSWORD, SECRET_NOTES, PASSPHRASE] {
        assert!(
            !contains(&sandbox.transcript, secret),
            "transcript leaks a secret"
        );
    }
    assert!(!contains(&vault_bytes(&sandbox.vault), SECRET_NOTES));
}

#[test]
fn config_manages_non_secret_settings() {
    let mut sandbox = Sandbox::new("config");
    let data = sandbox.dir.join("data");
    let expected_file = if cfg!(windows) {
        data.join("LorexisVault").join("config")
    } else if cfg!(target_os = "macos") {
        data.join("Library")
            .join("Application Support")
            .join("LorexisVault")
            .join("config")
    } else {
        data.join("lorexisvault").join("config")
    };

    let output = sandbox.run(&["config", "path"], "");
    expect(&output, 0);
    assert_eq!(
        stdout(&output).trim_end(),
        expected_file.display().to_string()
    );
    let output = sandbox.run(&["config", "keys"], "");
    expect(&output, 0);
    assert!(stdout(&output).contains("vault "));
    assert!(stdout(&output).contains("generate.length "));
    let output = sandbox.run(&["config"], "");
    expect(&output, 0);
    assert!(stdout(&output).contains("(not present)"));
    assert!(stdout(&output).contains("generate.length: 24 (built-in default)"));
    let output = sandbox.run(&["config", "get", "vault"], "");
    expect(&output, 5);

    // Invalid keys and values are usage errors that write nothing and never
    // echo the input.
    const SECRET: &str = "synthetic-config-secret";
    for args in [
        &["config", "set", SECRET, "x"][..],
        &["config", "get", SECRET],
        &["config", "unset", SECRET],
        &["config", "set", "vault", "synthetic-config-secret-relative"],
        &["config", "set", "vault", ""],
        &["config", "set", "generate.length", "7"],
        &["config", "set", "generate.length", SECRET],
        &["config", "set", "vault"],
        &["config", SECRET],
        &["config", "path", SECRET],
    ] {
        let output = sandbox.run(args, "");
        expect(&output, 2);
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    assert!(!contains(&sandbox.transcript, SECRET));
    assert!(!expected_file.exists());

    // A configured vault path is used when --vault and LVAULT_VAULT are absent.
    let configured = sandbox.dir.join("configured.lvault");
    let configured_arg = configured.to_str().unwrap().to_owned();
    let output = sandbox.run(&["config", "set", "vault", &configured_arg], "");
    expect(&output, 0);
    assert!(expected_file.is_file());
    let output = sandbox.run(&["config", "get", "vault"], "");
    expect(&output, 0);
    assert_eq!(stdout(&output).trim_end(), configured_arg);
    let output = sandbox.run(&["config"], "");
    expect(&output, 0);
    assert!(stdout(&output).contains("vault source: configuration file"));
    assert!(stdout(&output).contains(&format!("vault: {configured_arg}")));
    let output = sandbox.run(
        &["--passphrase-stdin", "init", "--kdf-profile", "minimum"],
        &lines(&[PASSPHRASE, PASSPHRASE]),
    );
    expect(&output, 0);
    assert!(configured.is_file());
    // --vault still wins over the configuration file.
    let output = sandbox.vault(&["config"], "");
    assert!(stdout(&output).contains("vault source: --vault option"));

    // generate.length changes the default generated length only.
    // A value with surrounding whitespace is refused, not stored and trimmed.
    for value in [" 40", "40 ", "40\u{a0}"] {
        let output = sandbox.run(&["config", "set", "generate.length", value], "");
        expect(&output, 2);
        assert!(stderr(&output).contains("whitespace"));
    }
    let output = sandbox.run(&["config", "set", "generate.length", "40"], "");
    expect(&output, 0);
    let output = sandbox.run(&["generate"], "");
    expect(&output, 0);
    assert_eq!(stdout(&output).trim_end().len(), 40);
    let output = sandbox.run(&["generate", "--length", "12"], "");
    assert_eq!(stdout(&output).trim_end().len(), 12);
    let output = sandbox.run(&["config"], "");
    assert!(stdout(&output).contains("generate.length: 40 (configuration file)"));

    // The file holds only the documented keys, never a secret.
    let text = std::fs::read_to_string(&expected_file).unwrap();
    assert!(text.contains("generate.length = 40"));
    assert!(!text.contains(PASSPHRASE));
    let leftovers: Vec<_> = std::fs::read_dir(expected_file.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.contains(".tmp-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    // A malformed file is an error naming the line, never a silent fallback;
    // path and unset still work.
    std::fs::write(
        &expected_file,
        format!("vault = {configured_arg}\ngenerate.length = 7\n"),
    )
    .unwrap();
    for args in [&["config"][..], &["generate"], &["config", "get", "vault"]] {
        let output = sandbox.run(args, "");
        expect(&output, 1);
        assert!(stderr(&output).contains("line 2"), "{args:?}");
    }
    let output = sandbox.run(&["--passphrase-stdin", "status"], "");
    expect(&output, 1);
    let output = sandbox.run(&["config", "path"], "");
    expect(&output, 0);
    let output = sandbox.run(&["config", "unset", "generate.length"], "");
    expect(&output, 0);
    assert!(stdout(&output).contains("Removed generate.length"));
    let output = sandbox.run(&["config"], "");
    expect(&output, 0);
    let output = sandbox.run(&["config", "unset", "generate.length"], "");
    expect(&output, 0);
    assert!(stdout(&output).contains("was not set"));
    let output = sandbox.run(&["config", "unset", "vault"], "");
    expect(&output, 0);
    let output = sandbox.run(&["config", "get", "vault"], "");
    expect(&output, 5);
}
