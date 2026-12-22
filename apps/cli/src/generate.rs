//! Command-line wording for the password generator in `vault-core`.

use vault_core::{PasswordError, generate_password};
use zeroize::Zeroizing;

pub use vault_core::{
    DEFAULT_GENERATED_LENGTH as DEFAULT_LENGTH, MAX_GENERATED_LENGTH as MAX_LENGTH,
    MIN_GENERATED_LENGTH as MIN_LENGTH, PasswordClasses as Classes,
};

use crate::error::CliError;

/// Generate a password from operating system randomness.
pub fn generate(length: usize, classes: Classes) -> Result<Zeroizing<String>, CliError> {
    generate_password(length, classes).map_err(CliError::from)
}

impl From<PasswordError> for CliError {
    fn from(error: PasswordError) -> Self {
        match error {
            PasswordError::InvalidLength => {
                Self::usage(format!("--length must be {MIN_LENGTH} to {MAX_LENGTH}"))
            }
            PasswordError::NoClasses => Self::usage("select at least one character class"),
            PasswordError::RandomnessUnavailable => {
                Self::runtime("operating system randomness unavailable")
            }
            _ => Self::runtime("password generation failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{RUNTIME, USAGE};

    #[test]
    fn invalid_requests_are_usage_errors() {
        let classes = |on| Classes {
            lowercase: on,
            uppercase: on,
            digits: on,
            symbols: on,
        };
        for length in [0, MIN_LENGTH - 1, MAX_LENGTH + 1] {
            assert_eq!(generate(length, classes(true)).unwrap_err().code, USAGE);
        }
        assert_eq!(generate(16, classes(false)).unwrap_err().code, USAGE);
    }

    #[test]
    fn randomness_failure_is_a_runtime_error() {
        let error = CliError::from(PasswordError::RandomnessUnavailable);
        assert_eq!(error.code, RUNTIME);
    }
}
