//! Password generation from operating system randomness.
//!
//! Each character is drawn uniformly from the selected alphabet by rejection
//! sampling: a random byte `b` is accepted only when `b < 256 - 256 % n`, so
//! `b % n` has no modulo bias. A password missing any selected class is
//! discarded whole and drawn again, which keeps the result uniform over all
//! passwords that contain every selected class.

use vault_crypto::fill_random;
use zeroize::Zeroizing;

use crate::error::CliError;

pub const MIN_LENGTH: usize = 8;
pub const MAX_LENGTH: usize = 128;
pub const DEFAULT_LENGTH: usize = 24;

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!#$%&()*+,-./:;<=>?@[]^_{|}~";
/// Whole-password draws before giving up. With at least eight characters
/// and every class at least ten percent of the alphabet, a draw lacks a class
/// with probability below one half, so this bound is never reached in practice.
const MAX_ATTEMPTS: usize = 256;

/// The character classes to draw from.
#[derive(Clone, Copy, Debug)]
pub struct Classes {
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Classes {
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

/// Generate a password from operating system randomness.
pub fn generate(length: usize, classes: Classes) -> Result<Zeroizing<String>, CliError> {
    generate_with(length, classes, |buffer| {
        fill_random(buffer)
            .map_err(|_| CliError::runtime("operating system randomness unavailable"))
    })
}

fn generate_with(
    length: usize,
    classes: Classes,
    mut fill: impl FnMut(&mut [u8]) -> Result<(), CliError>,
) -> Result<Zeroizing<String>, CliError> {
    if !(MIN_LENGTH..=MAX_LENGTH).contains(&length) {
        return Err(CliError::usage(format!(
            "--length must be {MIN_LENGTH} to {MAX_LENGTH}"
        )));
    }
    let sets = classes.selected();
    if sets.is_empty() {
        return Err(CliError::usage("select at least one character class"));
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
            let text = std::str::from_utf8(&password)
                .map_err(|_| CliError::runtime("password generation failed"))?;
            return Ok(Zeroizing::new(text.to_owned()));
        }
    }
    Err(CliError::runtime("password generation failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: Classes = Classes {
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
        let digits = Classes {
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
        for length in [MIN_LENGTH, DEFAULT_LENGTH, MAX_LENGTH] {
            let password = generate(length, ALL).unwrap();
            assert_eq!(password.len(), length);
            for set in [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS] {
                assert!(password.bytes().any(|byte| set.contains(&byte)));
            }
        }
    }

    #[test]
    fn deselected_classes_are_absent() {
        let classes = Classes {
            symbols: false,
            uppercase: false,
            ..ALL
        };
        let password = generate(64, classes).unwrap();
        assert!(
            password
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        );
    }

    #[test]
    fn invalid_requests_are_usage_errors() {
        for length in [0, MIN_LENGTH - 1, MAX_LENGTH + 1] {
            assert_eq!(generate(length, ALL).unwrap_err().code, crate::error::USAGE);
        }
        let none = Classes {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
        };
        assert_eq!(generate(16, none).unwrap_err().code, crate::error::USAGE);
    }

    #[test]
    fn randomness_failure_is_reported() {
        let error = generate_with(16, ALL, |_| Err(CliError::runtime("x"))).unwrap_err();
        assert_eq!(error.code, crate::error::RUNTIME);
    }
}
