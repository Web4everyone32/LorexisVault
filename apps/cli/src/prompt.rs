//! Secret input. Secrets never come from command-line arguments.
//!
//! Interactive mode reads each secret with a hidden terminal prompt. With
//! `--passphrase-stdin`, standard input is read once and each prompt, in
//! order, consumes one line, including confirmation prompts. A trailing `\r`
//! is removed from each line. After its last prompt, and before it changes
//! anything or prints a result, a command calls [`Prompter::ensure_consumed`]
//! so that unread non-empty lines are rejected instead of silently ignored.
//! Every buffer that holds a secret is wiped on drop. The standard library's
//! internal input buffer is not under this program's control and is not wiped.
//!
//! Terminal and standard input access goes through the [`Console`] trait so
//! that the prompting logic is unit-tested without a terminal. There are no
//! retries: a failed or mismatched prompt ends the command.

use std::collections::VecDeque;
use std::io::{self, BufRead, IsTerminal, Read, Write};

use zeroize::Zeroizing;

use crate::error::{CliError, USAGE};

/// The most standard input accepted with `--passphrase-stdin`.
const MAX_STDIN_BYTES: u64 = 1024 * 1024;

/// Access to the terminal and standard input.
pub trait Console {
    /// Whether standard input is an interactive terminal.
    fn stdin_is_terminal(&self) -> bool;
    /// Show `prompt` and read one line from the terminal without echo.
    fn read_hidden(&mut self, prompt: &str) -> io::Result<String>;
    /// Show `prompt` on standard error and read one visible line.
    fn read_line(&mut self, prompt: &str) -> io::Result<String>;
    /// Read standard input to its end, stopping after `limit` bytes.
    fn read_stdin(&mut self, limit: u64) -> io::Result<Zeroizing<Vec<u8>>>;
}

/// The process terminal and standard input.
struct SystemConsole;

impl Console for SystemConsole {
    fn stdin_is_terminal(&self) -> bool {
        io::stdin().is_terminal()
    }

    fn read_hidden(&mut self, prompt: &str) -> io::Result<String> {
        rpassword::prompt_password(prompt)
    }

    fn read_line(&mut self, prompt: &str) -> io::Result<String> {
        eprint!("{prompt}");
        io::stderr().flush().ok();
        let mut answer = String::new();
        io::stdin().lock().read_line(&mut answer)?;
        Ok(answer)
    }

    fn read_stdin(&mut self, limit: u64) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut buffer = Zeroizing::new(Vec::with_capacity(8 * 1024));
        io::stdin().lock().take(limit).read_to_end(&mut buffer)?;
        Ok(buffer)
    }
}

pub struct Prompter {
    stdin_mode: bool,
    lines: Option<VecDeque<Zeroizing<String>>>,
    console: Box<dyn Console>,
}

impl Prompter {
    pub fn new(stdin_mode: bool) -> Self {
        Self::with_console(stdin_mode, Box::new(SystemConsole))
    }

    fn with_console(stdin_mode: bool, console: Box<dyn Console>) -> Self {
        Self {
            stdin_mode,
            lines: None,
            console,
        }
    }

    pub fn stdin_mode(&self) -> bool {
        self.stdin_mode
    }

    /// Fail before any work if an interactive prompt would be impossible.
    pub fn ensure_available(&self) -> Result<(), CliError> {
        if !self.stdin_mode && !self.console.stdin_is_terminal() {
            return Err(CliError::usage(
                "standard input is not a terminal; use --passphrase-stdin to supply secrets",
            ));
        }
        Ok(())
    }

    /// Read one secret. `label` names the secret without its value.
    pub fn secret(&mut self, prompt: &str, label: &str) -> Result<Zeroizing<String>, CliError> {
        if self.stdin_mode {
            return self.next_line(label);
        }
        self.ensure_available()?;
        self.console
            .read_hidden(prompt)
            .map(Zeroizing::new)
            .map_err(|_| CliError::runtime("could not read the secret from the terminal"))
    }

    /// Read a new secret and its confirmation, which must match. A mismatch
    /// is invalid input (exit code 2).
    pub fn new_secret(
        &mut self,
        prompt: &str,
        confirm_prompt: &str,
        label: &str,
    ) -> Result<Zeroizing<String>, CliError> {
        let first = self.secret(prompt, label)?;
        let second = self.secret(confirm_prompt, &format!("{label} confirmation"))?;
        if first.as_bytes() != second.as_bytes() {
            return Err(CliError::new(
                USAGE,
                format!("the {label} and its confirmation do not match; nothing was changed"),
            ));
        }
        Ok(first)
    }

    /// Ask a yes or no question on an interactive terminal.
    pub fn confirm(&mut self, question: &str) -> Result<bool, CliError> {
        if self.stdin_mode || !self.console.stdin_is_terminal() {
            return Err(CliError::usage("confirmation needs a terminal; pass --yes"));
        }
        let answer = self
            .console
            .read_line(&format!("{question} [y/N] "))
            .map_err(|_| CliError::runtime("could not read the confirmation"))?;
        let answer = answer.trim();
        Ok(answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"))
    }

    /// Reject standard input lines that no prompt consumed.
    ///
    /// Call after the last prompt and before any change or result output.
    /// Empty trailing lines are accepted. Interactive mode and commands that
    /// never read standard input have nothing to check.
    pub fn ensure_consumed(&self) -> Result<(), CliError> {
        let leftover = self
            .lines
            .as_ref()
            .is_some_and(|lines| lines.iter().any(|line| !line.is_empty()));
        if leftover {
            return Err(CliError::new(
                USAGE,
                "standard input has more lines than this command reads; nothing was changed or shown",
            ));
        }
        Ok(())
    }

    /// For a command that reads no secret: with `--passphrase-stdin`, read
    /// standard input (unless it is a terminal, which would block) and
    /// reject any non-empty line before the command does anything.
    pub fn ensure_no_input(&mut self) -> Result<(), CliError> {
        if !self.stdin_mode || self.console.stdin_is_terminal() {
            return Ok(());
        }
        if self.lines.is_none() {
            self.lines = Some(self.read_stdin_lines()?);
        }
        self.ensure_consumed()
    }

    fn next_line(&mut self, label: &str) -> Result<Zeroizing<String>, CliError> {
        if self.lines.is_none() {
            self.lines = Some(self.read_stdin_lines()?);
        }
        self.lines
            .as_mut()
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| {
                CliError::new(
                    USAGE,
                    format!("standard input ended before the {label} line"),
                )
            })
    }

    fn read_stdin_lines(&mut self) -> Result<VecDeque<Zeroizing<String>>, CliError> {
        let buffer = self
            .console
            .read_stdin(MAX_STDIN_BYTES + 1)
            .map_err(|_| CliError::runtime("could not read standard input"))?;
        if buffer.len() as u64 > MAX_STDIN_BYTES {
            return Err(CliError::usage("standard input is too large"));
        }
        split_lines(&buffer)
    }
}

/// Split input into lines, removing one trailing `\r` per line. A final
/// newline does not start another line.
fn split_lines(input: &[u8]) -> Result<VecDeque<Zeroizing<String>>, CliError> {
    let mut lines = VecDeque::new();
    if input.is_empty() {
        return Ok(lines);
    }
    let body = input.strip_suffix(b"\n").unwrap_or(input);
    for line in body.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let text = std::str::from_utf8(line)
            .map_err(|_| CliError::usage("standard input is not UTF-8"))?;
        lines.push_back(Zeroizing::new(text.to_owned()));
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// What the test double saw, shared with the test after the prompter
    /// takes ownership of the double.
    #[derive(Default)]
    struct Log {
        hidden_prompts: Vec<String>,
        line_prompts: Vec<String>,
        stdin_reads: usize,
    }

    /// A scripted terminal: answers come from queues, and every prompt is
    /// recorded.
    struct FakeConsole {
        terminal: bool,
        hidden: VecDeque<io::Result<String>>,
        visible: VecDeque<io::Result<String>>,
        stdin: Vec<u8>,
        log: Rc<RefCell<Log>>,
    }

    impl FakeConsole {
        fn new(terminal: bool) -> (Self, Rc<RefCell<Log>>) {
            let log = Rc::new(RefCell::new(Log::default()));
            let console = Self {
                terminal,
                hidden: VecDeque::new(),
                visible: VecDeque::new(),
                stdin: Vec::new(),
                log: Rc::clone(&log),
            };
            (console, log)
        }

        fn hidden(mut self, answers: &[&str]) -> Self {
            self.hidden
                .extend(answers.iter().map(|answer| Ok((*answer).to_owned())));
            self
        }

        fn visible(mut self, answers: &[&str]) -> Self {
            self.visible
                .extend(answers.iter().map(|answer| Ok((*answer).to_owned())));
            self
        }

        fn stdin(mut self, bytes: &[u8]) -> Self {
            self.stdin = bytes.to_vec();
            self
        }
    }

    impl Console for FakeConsole {
        fn stdin_is_terminal(&self) -> bool {
            self.terminal
        }

        fn read_hidden(&mut self, prompt: &str) -> io::Result<String> {
            self.log.borrow_mut().hidden_prompts.push(prompt.to_owned());
            self.hidden
                .pop_front()
                .unwrap_or_else(|| Err(io::ErrorKind::UnexpectedEof.into()))
        }

        fn read_line(&mut self, prompt: &str) -> io::Result<String> {
            self.log.borrow_mut().line_prompts.push(prompt.to_owned());
            self.visible
                .pop_front()
                .unwrap_or_else(|| Err(io::ErrorKind::UnexpectedEof.into()))
        }

        fn read_stdin(&mut self, limit: u64) -> io::Result<Zeroizing<Vec<u8>>> {
            self.log.borrow_mut().stdin_reads += 1;
            let len = self.stdin.len().min(usize::try_from(limit).unwrap());
            Ok(Zeroizing::new(self.stdin[..len].to_vec()))
        }
    }

    fn prompter(stdin_mode: bool, console: FakeConsole) -> Prompter {
        Prompter::with_console(stdin_mode, Box::new(console))
    }

    fn texts(input: &[u8]) -> Vec<String> {
        split_lines(input)
            .unwrap()
            .into_iter()
            .map(|line| line.to_string())
            .collect()
    }

    #[test]
    fn lines_split_on_newlines_and_strip_carriage_returns() {
        assert_eq!(texts(b""), Vec::<String>::new());
        assert_eq!(texts(b"a"), ["a"]);
        assert_eq!(texts(b"a\n"), ["a"]);
        assert_eq!(texts(b"a\r\nb\r\n"), ["a", "b"]);
        assert_eq!(texts(b"a\n\nb"), ["a", "", "b"]);
        assert_eq!(texts(b"\n"), [""]);
    }

    #[test]
    fn non_utf8_input_is_rejected() {
        assert!(split_lines(b"\xff\n").is_err());
    }

    #[test]
    fn interactive_prompts_are_hidden_and_issued_in_order() {
        let (console, log) = FakeConsole::new(true);
        let console = console.hidden(&["synthetic-one", "synthetic-two"]);
        let mut prompter = prompter(false, console);
        prompter.ensure_available().unwrap();
        let first = prompter.secret("Vault passphrase: ", "vault passphrase");
        assert_eq!(first.unwrap().as_str(), "synthetic-one");
        let second = prompter.secret("Recovery passphrase: ", "recovery passphrase");
        assert_eq!(second.unwrap().as_str(), "synthetic-two");
        let log = log.borrow();
        assert_eq!(
            log.hidden_prompts,
            ["Vault passphrase: ", "Recovery passphrase: "]
        );
        assert_eq!(log.stdin_reads, 0);
        assert!(log.line_prompts.is_empty());
        // Interactive mode never reads standard input, so nothing is left over.
        prompter.ensure_consumed().unwrap();
    }

    #[test]
    fn interactive_new_secret_asks_twice_and_accepts_a_match() {
        let (console, log) = FakeConsole::new(true);
        let console = console.hidden(&["synthetic-new", "synthetic-new"]);
        let mut prompter = prompter(false, console);
        let secret = prompter
            .new_secret(
                "New vault passphrase: ",
                "Confirm new vault passphrase: ",
                "new vault passphrase",
            )
            .unwrap();
        assert_eq!(secret.as_str(), "synthetic-new");
        assert_eq!(
            log.borrow().hidden_prompts,
            ["New vault passphrase: ", "Confirm new vault passphrase: "]
        );
    }

    #[test]
    fn interactive_confirmation_mismatch_is_invalid_input_without_echo() {
        let (console, log) = FakeConsole::new(true);
        let console = console.hidden(&["synthetic-first", "synthetic-second"]);
        let mut prompter = prompter(false, console);
        let error = prompter
            .new_secret("New: ", "Confirm: ", "new vault passphrase")
            .unwrap_err();
        assert_eq!(error.code, USAGE);
        assert!(error.message.contains("do not match"));
        assert!(!error.message.contains("synthetic"));
        // No retry: exactly two prompts were shown.
        assert_eq!(log.borrow().hidden_prompts.len(), 2);
    }

    #[test]
    fn a_non_terminal_is_refused_before_any_read() {
        let (console, log) = FakeConsole::new(false);
        let console = console.hidden(&["synthetic-unused"]).stdin(b"synthetic\n");
        let mut prompter = prompter(false, console);
        let error = prompter.ensure_available().unwrap_err();
        assert_eq!(error.code, USAGE);
        assert!(error.message.contains("--passphrase-stdin"));
        let error = prompter.secret("Vault passphrase: ", "vault passphrase");
        assert_eq!(error.unwrap_err().code, USAGE);
        let error = prompter.confirm("Remove?").unwrap_err();
        assert_eq!(error.code, USAGE);
        let log = log.borrow();
        assert!(log.hidden_prompts.is_empty());
        assert!(log.line_prompts.is_empty());
        assert_eq!(log.stdin_reads, 0);
    }

    #[test]
    fn a_terminal_read_failure_is_a_runtime_error() {
        let (console, _) = FakeConsole::new(true);
        let mut prompter = prompter(false, console);
        let error = prompter.secret("Vault passphrase: ", "vault passphrase");
        assert_eq!(error.unwrap_err().code, crate::error::RUNTIME);
    }

    #[test]
    fn confirm_accepts_only_yes() {
        for (answer, expected) in [
            ("y\n", true),
            ("YES\r\n", true),
            (" yes \n", true),
            ("n\n", false),
            ("\n", false),
            ("yep\n", false),
            ("", false),
        ] {
            let (console, log) = FakeConsole::new(true);
            let mut prompter = prompter(false, console.visible(&[answer]));
            assert_eq!(prompter.confirm("Remove entry?").unwrap(), expected);
            assert_eq!(log.borrow().line_prompts, ["Remove entry? [y/N] "]);
        }
    }

    #[test]
    fn confirm_needs_interactive_mode() {
        let (console, log) = FakeConsole::new(true);
        let mut prompter = prompter(true, console.visible(&["y\n"]));
        assert_eq!(prompter.confirm("Remove?").unwrap_err().code, USAGE);
        assert!(log.borrow().line_prompts.is_empty());
    }

    #[test]
    fn stdin_mode_reads_standard_input_once_without_prompting() {
        let (console, log) = FakeConsole::new(true);
        let console = console.stdin(b"synthetic-a\r\nsynthetic-a\n");
        let mut prompter = prompter(true, console);
        let secret = prompter.new_secret("New: ", "Confirm: ", "new vault passphrase");
        assert_eq!(secret.unwrap().as_str(), "synthetic-a");
        prompter.ensure_consumed().unwrap();
        let log = log.borrow();
        assert_eq!(log.stdin_reads, 1);
        assert!(log.hidden_prompts.is_empty());
    }

    #[test]
    fn stdin_mode_reports_missing_lines_by_label() {
        let (console, _) = FakeConsole::new(false);
        let mut prompter = prompter(true, console.stdin(b"synthetic-only\n"));
        let error = prompter
            .new_secret("New: ", "Confirm: ", "new vault passphrase")
            .unwrap_err();
        assert_eq!(error.code, USAGE);
        assert!(error.message.contains("new vault passphrase confirmation"));
    }

    #[test]
    fn unread_non_empty_lines_are_rejected_without_echo() {
        let (console, _) = FakeConsole::new(false);
        let mut prompter = prompter(true, console.stdin(b"synthetic-p\nsynthetic-extra\n"));
        prompter
            .secret("Vault passphrase: ", "vault passphrase")
            .unwrap();
        let error = prompter.ensure_consumed().unwrap_err();
        assert_eq!(error.code, USAGE);
        assert!(!error.message.contains("synthetic"));
    }

    #[test]
    fn unread_empty_lines_are_accepted() {
        let (console, _) = FakeConsole::new(false);
        let mut prompter = prompter(true, console.stdin(b"synthetic-p\n\n\r\n"));
        prompter
            .secret("Vault passphrase: ", "vault passphrase")
            .unwrap();
        prompter.ensure_consumed().unwrap();
    }

    #[test]
    fn commands_without_prompts_reject_piped_input() {
        let (console, _) = FakeConsole::new(false);
        let mut piped = prompter(true, console.stdin(b"synthetic-stray\n"));
        let error = piped.ensure_no_input().unwrap_err();
        assert_eq!(error.code, USAGE);
        assert!(!error.message.contains("synthetic"));

        let (console, _) = FakeConsole::new(false);
        prompter(true, console.stdin(b"\n\r\n"))
            .ensure_no_input()
            .unwrap();

        // Interactive mode and a terminal on standard input read nothing.
        for (stdin_mode, terminal) in [(false, false), (true, true)] {
            let (console, log) = FakeConsole::new(terminal);
            prompter(stdin_mode, console.stdin(b"synthetic-stray\n"))
                .ensure_no_input()
                .unwrap();
            assert_eq!(log.borrow().stdin_reads, 0);
        }
    }

    #[test]
    fn oversized_standard_input_is_rejected() {
        let (console, _) = FakeConsole::new(false);
        let big = vec![b'a'; usize::try_from(MAX_STDIN_BYTES).unwrap() + 1];
        let mut prompter = prompter(true, console.stdin(&big));
        let error = prompter.secret("Vault passphrase: ", "vault passphrase");
        assert_eq!(error.unwrap_err().code, USAGE);
    }
}
