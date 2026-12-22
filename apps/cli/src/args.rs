//! Hand-written argument parsing. Option values are never echoed in errors.

use std::ffi::{OsStr, OsString};

use crate::error::CliError;

/// One accepted option of a command.
#[derive(Clone, Copy)]
pub struct Opt {
    pub name: &'static str,
    pub takes_value: bool,
    pub repeatable: bool,
}

pub const fn flag(name: &'static str) -> Opt {
    Opt {
        name,
        takes_value: false,
        repeatable: false,
    }
}

pub const fn value(name: &'static str) -> Opt {
    Opt {
        name,
        takes_value: true,
        repeatable: false,
    }
}

pub const fn repeated(name: &'static str) -> Opt {
    Opt {
        name,
        takes_value: true,
        repeatable: true,
    }
}

/// Options accepted by every command.
pub const GLOBAL: [Opt; 3] = [value("--vault"), flag("--passphrase-stdin"), flag("--help")];

/// Parsed options and positional arguments of one command.
#[derive(Default)]
pub struct Parsed {
    options: Vec<(&'static str, Option<OsString>)>,
    pub positionals: Vec<OsString>,
}

impl Parsed {
    pub fn has(&self, name: &str) -> bool {
        self.options.iter().any(|(option, _)| *option == name)
    }

    pub fn os_value(&self, name: &str) -> Option<&OsStr> {
        self.options
            .iter()
            .rev()
            .find(|(option, _)| *option == name)
            .and_then(|(_, value)| value.as_deref())
    }

    /// The UTF-8 value of an option, if present.
    pub fn str_value(&self, name: &str) -> Result<Option<&str>, CliError> {
        self.os_value(name)
            .map(|value| {
                value
                    .to_str()
                    .ok_or_else(|| CliError::usage(format!("{name} must be UTF-8")))
            })
            .transpose()
    }

    /// Every UTF-8 value of a repeatable option, in order.
    pub fn str_values(&self, name: &str) -> Result<Vec<&str>, CliError> {
        self.options
            .iter()
            .filter(|(option, _)| *option == name)
            .filter_map(|(_, value)| value.as_deref())
            .map(|value| {
                value
                    .to_str()
                    .ok_or_else(|| CliError::usage(format!("{name} must be UTF-8")))
            })
            .collect()
    }

    /// The positional argument at `index` as UTF-8.
    pub fn positional_str(&self, index: usize, what: &str) -> Result<Option<&str>, CliError> {
        self.positionals
            .get(index)
            .map(|value| {
                value
                    .to_str()
                    .ok_or_else(|| CliError::usage(format!("the {what} must be UTF-8")))
            })
            .transpose()
    }

    /// Reject options that cannot be combined.
    pub fn exclusive(&self, a: &str, b: &str) -> Result<(), CliError> {
        if self.has(a) && self.has(b) {
            return Err(CliError::usage(format!("{a} and {b} cannot be combined")));
        }
        Ok(())
    }
}

/// Parse command arguments against the command's options plus [`GLOBAL`].
///
/// Accepts `--name value`, `--name=value`, and `--` to end options. Unknown
/// options and extra positionals are usage errors that never echo the input.
pub fn parse(
    args: &[OsString],
    options: &[Opt],
    max_positionals: usize,
) -> Result<Parsed, CliError> {
    let mut parsed = Parsed::default();
    let mut rest = args.iter();
    let mut options_ended = false;
    while let Some(arg) = rest.next() {
        let text = arg.to_str();
        let is_option = !options_ended
            && match text {
                Some(text) => text.starts_with('-') && text != "-",
                None => arg.as_encoded_bytes().first() == Some(&b'-'),
            };
        if !is_option {
            if parsed.positionals.len() >= max_positionals {
                return Err(CliError::usage("too many arguments"));
            }
            parsed.positionals.push(arg.clone());
            continue;
        }
        let text = text.ok_or_else(CliError::unsupported)?;
        if text == "--" {
            options_ended = true;
            continue;
        }
        let text = if text == "-h" { "--help" } else { text };
        let (name, inline) = match text.split_once('=') {
            Some((name, value)) => (name, Some(OsString::from(value))),
            None => (text, None),
        };
        let option = options
            .iter()
            .chain(GLOBAL.iter())
            .find(|option| option.name == name)
            .ok_or_else(CliError::unsupported)?;
        if !option.repeatable && parsed.has(option.name) {
            return Err(CliError::usage(format!(
                "{} given more than once",
                option.name
            )));
        }
        let value =
            if option.takes_value {
                match inline {
                    Some(value) => Some(value),
                    None => Some(rest.next().cloned().ok_or_else(|| {
                        CliError::usage(format!("{} needs a value", option.name))
                    })?),
                }
            } else {
                if inline.is_some() {
                    return Err(CliError::usage(format!("{} takes no value", option.name)));
                }
                None
            };
        parsed.options.push((option.name, value));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    const OPTS: [Opt; 3] = [value("--title"), flag("--yes"), repeated("--tag")];

    #[test]
    fn parses_values_flags_and_positionals() {
        let parsed = parse(
            &os(&[
                "one", "--title", "T", "--tag=a", "--tag", "b", "--yes", "--", "--x",
            ]),
            &OPTS,
            2,
        )
        .unwrap();
        assert_eq!(parsed.str_value("--title").unwrap(), Some("T"));
        assert_eq!(parsed.str_values("--tag").unwrap(), ["a", "b"]);
        assert!(parsed.has("--yes"));
        assert_eq!(parsed.positionals, os(&["one", "--x"]));
    }

    #[test]
    fn rejects_unknown_duplicate_and_missing_values() {
        for args in [
            &["--unknown"][..],
            &["--title"],
            &["--title", "a", "--title", "b"],
            &["--yes=1"],
            &["a", "b", "c"],
        ] {
            let error = parse(&os(args), &OPTS, 2).err().expect("usage error");
            assert_eq!(error.code, crate::error::USAGE);
        }
    }

    #[test]
    fn usage_errors_do_not_echo_input() {
        let error = parse(&os(&["--synthetic-secret-flag"]), &OPTS, 0)
            .err()
            .unwrap();
        assert!(!error.message.contains("synthetic-secret"));
    }
}
