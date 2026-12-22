//! Password generation from operating system randomness.
//!
//! Each character is drawn uniformly from the selected alphabet by rejection
//! sampling: a random byte `b` is accepted only when `b < 256 - 256 % n`, so
//! `b % n` has no modulo bias. A password missing any selected class is
//! discarded whole and drawn again, which keeps the result uniform over all
//! passwords that contain every selected class.

use std::fmt;

use vault_crypto::fill_random;
use zeroize::Zeroizing;

/// The shortest password the generator makes.
pub const MIN_GENERATED_LENGTH: usize = 8;
/// The longest password the generator makes.
pub const MAX_GENERATED_LENGTH: usize = 128;
/// The length to offer when the user has not chosen one.
pub const DEFAULT_GENERATED_LENGTH: usize = 24;

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!#$%&()*+,-./:;<=>?@[]^_{|}~";
/// Whole-password draws before giving up. The worst case, eight characters
/// from all four classes, lacks a class with probability about 0.52, so all
/// 256 draws fail with probability below 10^-70.
const MAX_ATTEMPTS: usize = 256;

/// A password could not be generated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PasswordError {
    /// The length is outside [`MIN_GENERATED_LENGTH`] to
    /// [`MAX_GENERATED_LENGTH`].
    InvalidLength,
    /// No character class is selected.
    NoClasses,
    /// The random number generator failed.
    RandomnessUnavailable,
    /// Every attempt lacked a selected class, so the random source is broken.
    AttemptsExhausted,
}

impl fmt::Display for PasswordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "invalid password length",
            Self::NoClasses => "no character class is selected",
            Self::RandomnessUnavailable => "randomness is unavailable",
            Self::AttemptsExhausted => "password generation failed",
        })
    }
}

impl std::error::Error for PasswordError {}

/// The character classes to draw from.
#[derive(Clone, Copy, Debug)]
pub struct PasswordClasses {
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl PasswordClasses {
    fn selected(self) -> Vec<&'static [u8]> {
        [
            (self.lowercase, LOWERCASE),
            (self.uppercase, UPPERCASE),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ]
        .into_iter()
        .filter_map(|(on, set)| on.then_some(set))
        .collect()
    }
}

/// The largest byte value bound below which `b % n` is uniform.
fn accept_limit(n: usize) -> u16 {
    256 - (256 % n as u16)
}

/// Generate a password from operating system randomness. It contains at least
/// one character from every selected class.
///
/// # Errors
///
/// Returns a [`PasswordError`] for an invalid length, an empty class
/// selection, or a failed random source.
pub fn generate_password(
    length: usize,
    classes: PasswordClasses,
) -> Result<Zeroizing<String>, PasswordError> {
    generate_with(length, classes, |buffer| {
        fill_random(buffer).map_err(|_| PasswordError::RandomnessUnavailable)
    })
}

fn generate_with(
    length: usize,
    classes: PasswordClasses,
    mut fill: impl FnMut(&mut [u8]) -> Result<(), PasswordError>,
) -> Result<Zeroizing<String>, PasswordError> {
    if !(MIN_GENERATED_LENGTH..=MAX_GENERATED_LENGTH).contains(&length) {
        return Err(PasswordError::InvalidLength);
    }
    let sets = classes.selected();
    if sets.is_empty() {
        return Err(PasswordError::NoClasses);
    }
    let alphabet: Vec<u8> = sets.concat();
    let limit = accept_limit(alphabet.len());
    let mut random = Zeroizing::new([0_u8; 64]);
    let mut used = random.len();
    for _ in 0..MAX_ATTEMPTS {
        let mut password = Zeroizing::new(Vec::with_capacity(length));
        while password.len() < length {
            if used == random.len() {
                fill(&mut random[..])?;
                used = 0;
            }
            let byte = random[used];
            random[used] = 0;
            used += 1;
            if u16::from(byte) < limit {
                password.push(alphabet[usize::from(byte) % alphabet.len()]);
            }
        }
        if sets
            .iter()
            .all(|set| password.iter().any(|byte| set.contains(byte)))
        {
            let text =
                std::str::from_utf8(&password).map_err(|_| PasswordError::AttemptsExhausted)?;
            return Ok(Zeroizing::new(text.to_owned()));
        }
    }
    Err(PasswordError::AttemptsExhausted)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: PasswordClasses = PasswordClasses {
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: true,
    };

    #[test]
    fn accept_limit_is_a_multiple_of_the_alphabet() {
        for n in 1..=256 {
            let limit = accept_limit(n);
            assert_eq!(usize::from(limit) % n, 0, "{n}");
            assert!(256 - usize::from(limit) < n, "{n}");
        }
        assert_eq!(accept_limit(90), 180);
    }

    #[test]
    fn bytes_at_or_above_the_limit_are_rejected() {
        // Digits only: n = 10, limit = 250. Bytes 250..=255 must be skipped.
        let digits = PasswordClasses {
            lowercase: false,
            uppercase: false,
            digits: true,
            symbols: false,
        };
        let mut calls = 0;
        let password = generate_with(8, digits, |buffer| {
            calls += 1;
            for (i, byte) in buffer.iter_mut().enumerate() {
                *byte = if i % 2 == 0 { 255 } else { 253 + (i as u8 % 2) };
            }
            if calls > 1 {
                for (i, byte) in buffer.iter_mut().enumerate() {
                    *byte = i as u8;
                }
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(&*password, "01234567");
        assert_eq!(calls, 2);
    }

    #[test]
    fn passwords_have_the_requested_length_and_every_class() {
        for length in [
            MIN_GENERATED_LENGTH,
            DEFAULT_GENERATED_LENGTH,
            MAX_GENERATED_LENGTH,
        ] {
            let password = generate_password(length, ALL).unwrap();
            assert_eq!(password.len(), length);
            for set in [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS] {
                assert!(password.bytes().any(|byte| set.contains(&byte)));
            }
        }
    }

    #[test]
    fn deselected_classes_are_absent() {
        let classes = PasswordClasses {
            symbols: false,
            uppercase: false,
            ..ALL
        };
        let password = generate_password(64, classes).unwrap();
        assert!(
            password
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        );
    }

    #[test]
    fn invalid_requests_are_rejected() {
        for length in [0, MIN_GENERATED_LENGTH - 1, MAX_GENERATED_LENGTH + 1] {
            assert_eq!(
                generate_password(length, ALL).unwrap_err(),
                PasswordError::InvalidLength
            );
        }
        let none = PasswordClasses {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
        };
        assert_eq!(
            generate_password(16, none).unwrap_err(),
            PasswordError::NoClasses
        );
    }

    #[test]
    fn randomness_failure_is_reported() {
        let error =
            generate_with(16, ALL, |_| Err(PasswordError::RandomnessUnavailable)).unwrap_err();
        assert_eq!(error, PasswordError::RandomnessUnavailable);
    }
}
