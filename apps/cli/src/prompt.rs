//! Secret input. Secrets never come from command-line arguments.
//!
//! Interactive mode reads each secret with a hidden terminal prompt. With
//! `--passphrase-stdin`, standard input is read once and each prompt, in
//! order, consumes one line, including confirmation prompts. A trailing `\r`
//! is removed from each line. Every buffer that holds a secret is wiped on
//! drop. The standard library's internal input buffer is not under this
//! program's control and is not wiped.

use std::collections::VecDeque;
use std::io::{self, BufRead, IsTerminal, Read, Write};

use zeroize::Zeroizing;

use crate::error::CliError;

/// The most standard input accepted with `--passphrase-stdin`.
const MAX_STDIN_BYTES: u64 = 1024 * 1024;

pub struct Prompter {
    stdin_mode: bool,
    lines: Option<VecDeque<Zeroizing<String>>>,
}

impl Prompter {
    pub fn new(stdin_mode: bool) -> Self {
        Self {
            stdin_mode,
            lines: None,
        }
    }

    pub fn stdin_mode(&self) -> bool {
        self.stdin_mode
    }

    /// Fail before any work if an interactive prompt would be impossible.
    pub fn ensure_available(&self) -> Result<(), CliError> {
        if !self.stdin_mode && !io::stdin().is_terminal() {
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
        rpassword::prompt_password(prompt)
            .map(Zeroizing::new)
            .map_err(|_| CliError::runtime("could not read the secret from the terminal"))
    }

    /// Read a new secret and its confirmation, which must match.
    pub fn new_secret(
        &mut self,
        prompt: &str,
        confirm_prompt: &str,
        label: &str,
    ) -> Result<Zeroizing<String>, CliError> {
        let first = self.secret(prompt, label)?;
        let second = self.secret(confirm_prompt, &format!("{label} confirmation"))?;
        if first.as_bytes() != second.as_bytes() {
            return Err(CliError::runtime(format!(
                "the {label} and its confirmation do not match"
            )));
        }
        Ok(first)
    }

    /// Ask a yes or no question on an interactive terminal.
    pub fn confirm(&self, question: &str) -> Result<bool, CliError> {
        let stdin = io::stdin();
        if self.stdin_mode || !stdin.is_terminal() {
            return Err(CliError::usage("confirmation needs a terminal; pass --yes"));
        }
        eprint!("{question} [y/N] ");
        io::stderr().flush().ok();
        let mut answer = String::new();
        stdin
            .lock()
            .read_line(&mut answer)
            .map_err(|_| CliError::runtime("could not read the confirmation"))?;
        let answer = answer.trim();
        Ok(answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"))
    }

    fn next_line(&mut self, label: &str) -> Result<Zeroizing<String>, CliError> {
        if self.lines.is_none() {
            self.lines = Some(read_stdin_lines()?);
        }
        self.lines
            .as_mut()
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| CliError::usage(format!("standard input ended before the {label} line")))
    }
}

fn read_stdin_lines() -> Result<VecDeque<Zeroizing<String>>, CliError> {
    let mut buffer = Zeroizing::new(Vec::with_capacity(8 * 1024));
    io::stdin()
        .lock()
        .take(MAX_STDIN_BYTES + 1)
        .read_to_end(&mut buffer)
        .map_err(|_| CliError::runtime("could not read standard input"))?;
    if buffer.len() as u64 > MAX_STDIN_BYTES {
        return Err(CliError::usage("standard input is too large"));
    }
    split_lines(&buffer)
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
}
