//! Interactive prompts through a real pseudo-terminal.
//!
//! These tests drive the built `lvault` binary under the system `script`
//! utility, which allocates a pseudo-terminal, so the hidden prompt path
//! (rpassword on `/dev/tty`) and the yes/no confirmation run exactly as they
//! do for a person at a terminal. No dependency is added.
//!
//! * Linux (util-linux): `script -qec "<command>" /dev/null`
//! * macOS and the BSDs: `script -q /dev/null <command...>`
//!
//! Where `script` is missing, and on Windows (ConPTY is not attempted), each
//! test prints `NOT RUN` and returns. Such a run is not evidence that the
//! interactive path works.
//!
//! A passphrase is typed only after its prompt appears and a short pause,
//! because the terminal echoes input until rpassword turns echo off just
//! after printing the prompt. Every secret is synthetic.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Report a skipped check on the real standard error, which the test
/// harness does not capture, so a skip is visible in normal test output and
/// is never mistaken for a pass.
macro_rules! not_run {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

const PASSPHRASE: &str = "synthetic-tty-passphrase-93";
const WRONG: &str = "synthetic-tty-wrong-passphrase";
const ENTRY_PASSWORD: &str = "synthetic-tty-entry-password";
/// The longest a single step may take, to keep a broken run from hanging CI.
const STEP: Duration = Duration::from_secs(60);
/// The pause between seeing a prompt and typing, so echo is already off.
const SETTLE: Duration = Duration::from_millis(500);

struct Pty {
    child: Child,
    stdin: Option<ChildStdin>,
    output: Arc<Mutex<Vec<u8>>>,
    reader: Option<JoinHandle<()>>,
}

/// Quote one word for `sh -c`.
fn shell_quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// Why the pseudo-terminal tests cannot run here, if they cannot.
fn not_run_reason() -> Option<&'static str> {
    if !cfg!(unix) {
        return Some("pseudo-terminal tests need Unix; Windows ConPTY is not attempted");
    }
    match Command::new("script")
        .arg("-V")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Some("the script utility is not installed")
        }
        _ => None,
    }
}

fn sandbox(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("lvault-pty")
        .join(name);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).expect("remove the previous test directory");
    }
    std::fs::create_dir_all(&dir).expect("create the test directory");
    dir
}

/// Apply the same isolation as the other integration tests.
fn isolate(command: &mut Command, dir: &Path) {
    let data = dir.join("data");
    command
        .env_remove("LVAULT_VAULT")
        .env_remove("LVAULT_CONFIG")
        .env("APPDATA", &data)
        .env("XDG_DATA_HOME", &data)
        .env("XDG_CONFIG_HOME", &data)
        .env("HOME", &data);
}

impl Pty {
    /// Start `lvault args...` under a pseudo-terminal.
    fn spawn(dir: &Path, args: &[&str]) -> Self {
        let binary = env!("CARGO_BIN_EXE_lvault");
        let mut command = Command::new("script");
        if cfg!(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        )) {
            command.args(["-q", "/dev/null", binary]).args(args);
        } else {
            let line = std::iter::once(binary)
                .chain(args.iter().copied())
                .map(shell_quote)
                .collect::<Vec<_>>()
                .join(" ");
            command.args(["-qec", &line, "/dev/null"]);
        }
        isolate(&mut command, dir);
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start script");
        let stdin = child.stdin.take();
        let mut stdout = child.stdout.take().expect("piped stdout");
        let output = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&output);
        let reader = std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(read) = stdout.read(&mut chunk) {
                if read == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&chunk[..read]);
            }
        });
        Self {
            child,
            stdin,
            output,
            reader: Some(reader),
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.output.lock().unwrap()).into_owned()
    }

    /// Wait until the terminal shows `needle`.
    #[track_caller]
    fn expect(&mut self, needle: &str) {
        let start = Instant::now();
        while !self.text().contains(needle) {
            if start.elapsed() > STEP {
                let _ = self.child.kill();
                panic!(
                    "timed out waiting for {needle:?}; terminal showed:\n{}",
                    self.text()
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Wait for `prompt`, pause, then type `line` and Enter.
    #[track_caller]
    fn answer(&mut self, prompt: &str, line: &str) {
        self.expect(prompt);
        std::thread::sleep(SETTLE);
        let stdin = self.stdin.as_mut().expect("open stdin");
        stdin.write_all(line.as_bytes()).expect("type");
        stdin.write_all(b"\n").expect("type Enter");
        stdin.flush().expect("flush");
    }

    /// Wait for the program to exit. Standard input stays open until then,
    /// because util-linux `script` forwards its end as end-of-file.
    fn finish(mut self) -> (Option<i32>, String) {
        let start = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("poll script") {
                break status;
            }
            if start.elapsed() > STEP {
                let _ = self.child.kill();
                panic!(
                    "timed out waiting for exit; terminal showed:\n{}",
                    self.text()
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        drop(self.stdin.take());
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        (status.code(), self.text())
    }
}

/// Exit codes pass through util-linux `script -e`; BSD `script` is not
/// relied on for them.
fn exit_code_is_reliable() -> bool {
    cfg!(target_os = "linux")
}

#[track_caller]
fn assert_not_echoed(text: &str, secret: &str) {
    assert!(
        !text.contains(secret),
        "a typed secret was echoed; terminal showed:\n{text}"
    );
}

#[test]
fn hidden_prompts_work_through_a_terminal_without_echo() {
    if let Some(reason) = not_run_reason() {
        not_run!("NOT RUN: {reason}");
        return;
    }
    let dir = sandbox("prompts");
    let vault = dir.join("vault.lvault");
    let vault_arg = vault.to_str().unwrap();

    let mut pty = Pty::spawn(
        &dir,
        &["--vault", vault_arg, "init", "--kdf-profile", "minimum"],
    );
    pty.answer("New vault passphrase:", PASSPHRASE);
    pty.answer("Confirm new vault passphrase:", PASSPHRASE);
    pty.expect("Created an empty vault");
    let (code, text) = pty.finish();
    assert_not_echoed(&text, PASSPHRASE);
    if exit_code_is_reliable() {
        assert_eq!(code, Some(0), "{text}");
    }
    assert!(vault.is_file());

    let mut pty = Pty::spawn(&dir, &["--vault", vault_arg, "unlock"]);
    pty.answer("Vault passphrase:", PASSPHRASE);
    pty.expect("verified 0 entries");
    let (code, text) = pty.finish();
    assert_not_echoed(&text, PASSPHRASE);
    if exit_code_is_reliable() {
        assert_eq!(code, Some(0), "{text}");
    }

    let mut pty = Pty::spawn(&dir, &["--vault", vault_arg, "unlock"]);
    pty.answer("Vault passphrase:", WRONG);
    pty.expect("could not unlock");
    let (code, text) = pty.finish();
    assert_not_echoed(&text, WRONG);
    if exit_code_is_reliable() {
        assert_eq!(code, Some(3), "{text}");
    }

    // An entry password typed at the terminal is stored and not echoed.
    let mut pty = Pty::spawn(&dir, &["--vault", vault_arg, "add", "Mail"]);
    pty.answer("Vault passphrase:", PASSPHRASE);
    pty.answer("Entry password (empty for none):", ENTRY_PASSWORD);
    pty.answer("Confirm entry password:", ENTRY_PASSWORD);
    pty.expect("Added entry");
    let (_, text) = pty.finish();
    assert_not_echoed(&text, PASSPHRASE);
    assert_not_echoed(&text, ENTRY_PASSWORD);

    // The password is shown only when explicitly requested.
    let mut pty = Pty::spawn(
        &dir,
        &["--vault", vault_arg, "get", "Mail", "--field", "password"],
    );
    pty.answer("Vault passphrase:", PASSPHRASE);
    pty.expect(ENTRY_PASSWORD);
    let (_, text) = pty.finish();
    assert_not_echoed(&text, PASSPHRASE);
}

#[test]
fn terminal_confirmation_mismatch_and_refusal() {
    if let Some(reason) = not_run_reason() {
        not_run!("NOT RUN: {reason}");
        return;
    }
    let dir = sandbox("confirm");
    let vault = dir.join("vault.lvault");
    let vault_arg = vault.to_str().unwrap();

    // A mismatched confirmation is invalid input and creates nothing.
    let mut pty = Pty::spawn(
        &dir,
        &["--vault", vault_arg, "init", "--kdf-profile", "minimum"],
    );
    pty.answer("New vault passphrase:", PASSPHRASE);
    pty.answer("Confirm new vault passphrase:", WRONG);
    pty.expect("do not match");
    let (code, text) = pty.finish();
    assert_not_echoed(&text, PASSPHRASE);
    assert_not_echoed(&text, WRONG);
    if exit_code_is_reliable() {
        assert_eq!(code, Some(2), "{text}");
    }
    assert!(!vault.exists());

    let mut pty = Pty::spawn(
        &dir,
        &["--vault", vault_arg, "init", "--kdf-profile", "minimum"],
    );
    pty.answer("New vault passphrase:", PASSPHRASE);
    pty.answer("Confirm new vault passphrase:", PASSPHRASE);
    pty.expect("Created an empty vault");
    pty.finish();
    let mut pty = Pty::spawn(&dir, &["--vault", vault_arg, "add", "Mail"]);
    pty.answer("Vault passphrase:", PASSPHRASE);
    pty.answer("Entry password (empty for none):", "");
    pty.answer("Confirm entry password:", "");
    pty.expect("Added entry");
    pty.finish();

    // The yes/no question reads a visible answer from the terminal.
    let mut pty = Pty::spawn(&dir, &["--vault", vault_arg, "remove", "Mail"]);
    pty.answer("Vault passphrase:", PASSPHRASE);
    pty.answer("[y/N]", "n");
    pty.expect("Nothing was removed.");
    let (code, text) = pty.finish();
    assert_not_echoed(&text, PASSPHRASE);
    if exit_code_is_reliable() {
        assert_eq!(code, Some(0), "{text}");
    }

    let mut pty = Pty::spawn(&dir, &["--vault", vault_arg, "remove", "Mail"]);
    pty.answer("Vault passphrase:", PASSPHRASE);
    pty.answer("[y/N]", "yes");
    pty.expect("to the trash");
    pty.finish();

    // Emptying the trash asks again before deleting permanently.
    let mut pty = Pty::spawn(&dir, &["--vault", vault_arg, "empty-trash"]);
    pty.answer("Vault passphrase:", PASSPHRASE);
    pty.answer("This cannot be undone. [y/N]", "y");
    pty.expect("Permanently deleted 1 entries");
    pty.finish();
}
