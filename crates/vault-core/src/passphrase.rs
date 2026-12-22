//! Word-based passphrase generation.
//!
//! The wordlist is a parameter: the project does not yet ship a production
//! list. Words are drawn uniformly and independently with rejection sampling
//! over 32-bit values from the operating system's random number generator,
//! so the entropy is exactly `words × log2(wordlist length)` bits, given by
//! [`passphrase_entropy_bits`]. That holds because the words are distinct
//! and none contains any character of the separator, so every passphrase
//! comes from exactly one sequence of draws.

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

/// The fewest words a generated passphrase may have.
pub const MIN_PASSPHRASE_WORDS: usize = 1;
/// The most words a generated passphrase may have.
pub const MAX_PASSPHRASE_WORDS: usize = 64;
/// The smallest accepted wordlist.
pub const MIN_WORDLIST_LEN: usize = 2;

/// Random draws allowed per word before the source is treated as broken. A
/// working source exceeds this with probability below 2^-1000.
const MAX_DRAWS_PER_WORD: usize = 1000;

/// A passphrase could not be generated. Words are never included.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PassphraseError {
    /// The word count is outside [`MIN_PASSPHRASE_WORDS`] to
    /// [`MAX_PASSPHRASE_WORDS`].
    InvalidWordCount,
    /// The wordlist is too short or too long, or holds an empty, duplicate,
    /// or control-character word, or a word containing the separator.
    InvalidWordlist,
    /// The separator is empty or holds a control character.
    InvalidSeparator,
    /// The random number generator failed.
    RandomnessUnavailable,
}

impl fmt::Display for PassphraseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidWordCount => "invalid passphrase word count",
            Self::InvalidWordlist => "invalid passphrase wordlist",
            Self::InvalidSeparator => "invalid passphrase separator",
            Self::RandomnessUnavailable => "randomness is unavailable",
        })
    }
}

impl std::error::Error for PassphraseError {}

/// Bits of entropy of a passphrase of `words` words drawn uniformly from a
/// list of `wordlist_len` distinct words.
pub fn passphrase_entropy_bits(wordlist_len: usize, words: usize) -> f64 {
    if wordlist_len == 0 {
        return 0.0;
    }
    // Both values are far below 2^53, so the conversions are exact.
    #[allow(clippy::cast_precision_loss)]
    let bits = words as f64 * (wordlist_len as f64).log2();
    bits
}

/// Generate a passphrase of `words` words joined by `separator`, using the
/// operating system's random number generator.
///
/// # Errors
///
/// Returns a [`PassphraseError`] for invalid parameters or a failed random
/// source.
pub fn generate_passphrase(
    wordlist: &[&str],
    words: usize,
    separator: &str,
) -> Result<Zeroizing<String>, PassphraseError> {
    generate_passphrase_with(wordlist, words, separator, vault_crypto::fill_random)
}

/// [`generate_passphrase`] with an explicit random source, which must fill the
/// whole buffer with independent uniform bytes.
///
/// # Errors
///
/// Returns a [`PassphraseError`] for invalid parameters or a failed random
/// source.
pub fn generate_passphrase_with<E>(
    wordlist: &[&str],
    words: usize,
    separator: &str,
    mut fill: impl FnMut(&mut [u8]) -> Result<(), E>,
) -> Result<Zeroizing<String>, PassphraseError> {
    if !(MIN_PASSPHRASE_WORDS..=MAX_PASSPHRASE_WORDS).contains(&words) {
        return Err(PassphraseError::InvalidWordCount);
    }
    if separator.is_empty() || separator.chars().any(char::is_control) {
        return Err(PassphraseError::InvalidSeparator);
    }
    check_wordlist(wordlist, separator)?;
    let count = u64::try_from(wordlist.len()).map_err(|_| PassphraseError::InvalidWordlist)?;
    // Accept draws below the largest multiple of `count` that fits in 32 bits.
    let space = 1_u64 << 32;
    let zone = space - space % count;

    let longest = wordlist.iter().map(|word| word.len()).max().unwrap_or(0);
    let capacity = words * longest + (words - 1) * separator.len();
    // Reserve the full size so no reallocation leaves a partial copy behind.
    let mut out = Zeroizing::new(String::with_capacity(capacity));
    let mut buffer = Zeroizing::new([0_u8; 4]);
    for position in 0..words {
        let index = draw(&mut fill, &mut buffer, zone, count)?;
        if position > 0 {
            out.push_str(separator);
        }
        out.push_str(wordlist[index]);
    }
    Ok(out)
}

fn draw<E>(
    fill: &mut impl FnMut(&mut [u8]) -> Result<(), E>,
    buffer: &mut [u8; 4],
    zone: u64,
    count: u64,
) -> Result<usize, PassphraseError> {
    for _ in 0..MAX_DRAWS_PER_WORD {
        if fill(buffer).is_err() {
            buffer.zeroize();
            return Err(PassphraseError::RandomnessUnavailable);
        }
        let value = u64::from(u32::from_be_bytes(*buffer));
        buffer.zeroize();
        if value < zone {
            return usize::try_from(value % count).map_err(|_| PassphraseError::InvalidWordlist);
        }
    }
    Err(PassphraseError::RandomnessUnavailable)
}

fn check_wordlist(wordlist: &[&str], separator: &str) -> Result<(), PassphraseError> {
    if wordlist.len() < MIN_WORDLIST_LEN || u32::try_from(wordlist.len()).is_err() {
        return Err(PassphraseError::InvalidWordlist);
    }
    if wordlist.iter().any(|word| {
        // No word may contain any character of the separator, so the joined
        // passphrase splits back into exactly one sequence of words and
        // distinct draws give distinct passphrases.
        word.is_empty()
            || word.chars().any(char::is_control)
            || word.chars().any(|c| separator.contains(c))
    }) {
        return Err(PassphraseError::InvalidWordlist);
    }
    let mut sorted = wordlist.to_vec();
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(PassphraseError::InvalidWordlist);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic test wordlist; not for production use.
    const WORDS: [&str; 4] = ["amber", "birch", "cedar", "delta"];

    /// A random source that replays fixed 32-bit values.
    fn replay(values: &[u32]) -> impl FnMut(&mut [u8]) -> Result<(), ()> + '_ {
        let mut values = values.iter();
        move |buffer: &mut [u8]| {
            let value = values.next().ok_or(())?;
            buffer.copy_from_slice(&value.to_be_bytes());
            Ok(())
        }
    }

    #[test]
    fn words_are_chosen_by_index_and_joined() {
        let phrase = generate_passphrase_with(&WORDS, 3, "-", replay(&[0, 5, 2])).unwrap();
        assert_eq!(*phrase, "amber-birch-cedar");
        let phrase = generate_passphrase_with(&WORDS, 1, " ", replay(&[3])).unwrap();
        assert_eq!(*phrase, "delta");
    }

    #[test]
    fn draws_above_the_uniform_zone_are_rejected() {
        // 2^32 is not a multiple of 3, so the top value is outside the zone.
        let list = ["one", "two", "three"];
        let phrase = generate_passphrase_with(&list, 1, "-", replay(&[u32::MAX, 4])).unwrap();
        assert_eq!(*phrase, "two");
        let zone_end = u32::MAX - 1; // 2^32 - 2 is the last accepted draw: 3 * k - 1.
        let phrase = generate_passphrase_with(&list, 1, "-", replay(&[zone_end])).unwrap();
        assert_eq!(*phrase, list[usize::try_from(zone_end % 3).unwrap()]);
        // A power-of-two list accepts every draw.
        let phrase = generate_passphrase_with(&WORDS, 1, "-", replay(&[u32::MAX])).unwrap();
        assert_eq!(*phrase, "delta");
    }

    #[test]
    fn a_failing_or_stuck_source_is_reported() {
        assert_eq!(
            generate_passphrase_with(&WORDS, 2, "-", replay(&[1])).map(drop),
            Err(PassphraseError::RandomnessUnavailable)
        );
        let list = ["one", "two", "three"];
        let stuck = |buffer: &mut [u8]| -> Result<(), ()> {
            buffer.fill(0xff);
            Ok(())
        };
        assert_eq!(
            generate_passphrase_with(&list, 1, "-", stuck).map(drop),
            Err(PassphraseError::RandomnessUnavailable)
        );
    }

    #[test]
    fn invalid_parameters_are_rejected() {
        let ok = || replay(&[0; 8]);
        assert_eq!(
            generate_passphrase_with(&WORDS, 0, "-", ok()).map(drop),
            Err(PassphraseError::InvalidWordCount)
        );
        assert_eq!(
            generate_passphrase_with(&WORDS, MAX_PASSPHRASE_WORDS + 1, "-", ok()).map(drop),
            Err(PassphraseError::InvalidWordCount)
        );
        for separator in ["", "\n"] {
            assert_eq!(
                generate_passphrase_with(&WORDS, 2, separator, ok()).map(drop),
                Err(PassphraseError::InvalidSeparator)
            );
        }
        for list in [
            &["only"][..],
            &["a", "a"],
            &["a", ""],
            &["a", "b\tc"],
            &["a-b", "c"],
        ] {
            assert_eq!(
                generate_passphrase_with(list, 2, "-", ok()).map(drop),
                Err(PassphraseError::InvalidWordlist),
                "{list:?}"
            );
        }
    }

    #[test]
    fn entropy_is_words_times_log2_of_the_list() {
        assert!((passphrase_entropy_bits(4, 3) - 6.0).abs() < 1e-12);
        assert!((passphrase_entropy_bits(7776, 6) - 6.0 * 7776_f64.log2()).abs() < 1e-9);
        assert!((passphrase_entropy_bits(7776, 6) - 77.548_875).abs() < 1e-5);
        assert!(passphrase_entropy_bits(0, 6).abs() < f64::EPSILON);
        assert!(passphrase_entropy_bits(1, 6).abs() < f64::EPSILON);
    }

    #[test]
    fn the_os_source_produces_valid_and_roughly_uniform_phrases() {
        let mut counts = [0_usize; 4];
        for _ in 0..400 {
            let phrase = generate_passphrase(&WORDS, 5, " ").unwrap();
            let words: Vec<&str> = phrase.split(' ').collect();
            assert_eq!(words.len(), 5);
            for word in words {
                let index = WORDS.iter().position(|w| *w == word).unwrap();
                counts[index] += 1;
            }
        }
        // 2000 draws, 500 expected per word; the bound is about 8 standard
        // deviations, so a correct generator essentially never fails.
        for count in counts {
            assert!((340..=660).contains(&count), "{counts:?}");
        }
    }

    #[test]
    fn words_sharing_separator_characters_are_rejected() {
        // "a-" + "--" + "b" and "a" + "--" + "-b" would both give "a---b".
        assert_eq!(
            check_wordlist(&["a", "a-", "b", "-b"], "--"),
            Err(PassphraseError::InvalidWordlist)
        );
        assert_eq!(check_wordlist(&["a", "b", "c", "d"], "--"), Ok(()));
    }

    #[test]
    fn errors_have_messages() {
        for error in [
            PassphraseError::InvalidWordCount,
            PassphraseError::InvalidWordlist,
            PassphraseError::InvalidSeparator,
            PassphraseError::RandomnessUnavailable,
        ] {
            assert!(!error.to_string().is_empty());
        }
    }
}
