//! `lvault`, the LorexisVault command-line client.
//!
//! The CLI parses arguments, reads secrets from protected prompts or standard
//! input, and maps typed failures to documented exit codes. Vault logic lives
//! in `vault-core` and persistence in `vault-storage`.
//!
//! `init` and `change-password` accept an undocumented `--kdf-profile minimum`
//! option that selects the smallest accepted Argon2id profile. It exists only
//! so automated tests run quickly, prints a warning, and is never shown in
//! help output.

use std::ffi::OsString;
use std::process::ExitCode;

mod args;
mod commands;
mod completions;
mod config;
mod error;
mod generate;
mod help;
mod paths;
mod prompt;
mod text;

use commands::Globals;
use error::{CliError, OK};

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{}", error.message);
            ExitCode::from(error.code)
        }
    }
}

fn run(args: &[OsString]) -> Result<u8, CliError> {
    let utf8 = |arg: &OsString| arg.to_str().map(str::to_owned);
    match args {
        [] => {
            help::print_main_help();
            return Ok(OK);
        }
        [only] if matches!(utf8(only).as_deref(), Some("-h" | "--help")) => {
            help::print_main_help();
            return Ok(OK);
        }
        [only] if matches!(utf8(only).as_deref(), Some("-V" | "--version")) => {
            println!("lvault {}", env!("CARGO_PKG_VERSION"));
            return Ok(OK);
        }
        _ => {}
    }

    // Global options may precede the command name.
    let mut globals = Globals {
        vault: None,
        passphrase_stdin: false,
    };
    let mut index = 0;
    loop {
        let arg = args.get(index).ok_or_else(CliError::unsupported)?;
        match arg.to_str() {
            Some("--passphrase-stdin") => {
                globals.passphrase_stdin = true;
                index += 1;
            }
            Some("--vault") => {
                if globals.vault.is_some() {
                    return Err(CliError::usage("--vault given more than once"));
                }
                let path = args
                    .get(index + 1)
                    .ok_or_else(|| CliError::usage("--vault needs a value"))?;
                globals.vault = Some(path.clone());
                index += 2;
            }
            Some(text) if text.starts_with("--vault=") => {
                if globals.vault.is_some() {
                    return Err(CliError::usage("--vault given more than once"));
                }
                globals.vault = Some(OsString::from(&text["--vault=".len()..]));
                index += 1;
            }
            Some("help") => return help_command(&args[index + 1..]),
            Some(command) if help::command(command).is_some() => {
                let rest = &args[index + 1..];
                if globals.vault.is_some() && has_vault_option(rest) {
                    return Err(CliError::usage("--vault given more than once"));
                }
                return commands::run(command, rest, globals);
            }
            _ => return Err(CliError::unsupported()),
        }
    }
}

fn has_vault_option(args: &[OsString]) -> bool {
    args.iter()
        .take_while(|arg| arg.to_str() != Some("--"))
        .filter_map(|arg| arg.to_str())
        .any(|arg| arg == "--vault" || arg.starts_with("--vault="))
}

fn help_command(args: &[OsString]) -> Result<u8, CliError> {
    match args {
        [] => help::print_main_help(),
        [name] => {
            let spec = name
                .to_str()
                .and_then(help::command)
                .ok_or_else(CliError::unsupported)?;
            println!("{}", spec.help);
        }
        _ => return Err(CliError::unsupported()),
    }
    Ok(OK)
}
