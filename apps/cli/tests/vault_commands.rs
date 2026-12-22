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
            .env("APPDATA", &data)
            .env("XDG_DATA_HOME", &data)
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
    assert!(stdout(&output).contains("Removed entry"));
    let output = sandbox.vault(&["remove", "Bank", "--yes"], &lines(&[PASSPHRASE]));
    expect(&output, 5);

    let output = sandbox.vault(&["list"], &lines(&[PASSPHRASE]));
    expect(&output, 0);
    assert_eq!(stdout(&output).lines().count(), 1);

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
        let output = sandbox.vault(args, &lines(&[PASSPHRASE, "x", "x"]));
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
    expect(&output, 1);
    assert!(stderr(&output).contains("do not match"));
    assert!(!sandbox.vault.exists());

    // Standard input that ends early is a usage error.
    let output = sandbox.vault(&["init", "--kdf-profile", "minimum"], &lines(&[PASSPHRASE]));
    expect(&output, 2);
    assert!(!sandbox.vault.exists());

    // An empty passphrase is rejected.
    let output = sandbox.vault(&["init", "--kdf-profile", "minimum"], &lines(&["", ""]));
    expect(&output, 1);
    assert!(!sandbox.vault.exists());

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
        "generate",
        "backup",
        "export",
        "verify-package",
        "restore",
        "change-password",
        "rotate-key",
        "config",
        "doctor",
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
        .stdin(Stdio::null())
        .output()
        .unwrap();
    expect(&output, 0);
    assert!(stdout(&output).contains("LVAULT_VAULT environment variable"));
    assert!(stdout(&output).contains(&format!("vault: {}", vault.display())));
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
    expect(&output, 1);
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
    expect(&output, 1);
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
