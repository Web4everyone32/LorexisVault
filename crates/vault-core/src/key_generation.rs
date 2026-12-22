use std::fmt;
use std::num::NonZeroU64;

/// The ordinal of a key within a single vault key lineage.
///
/// This value models ordering only. A generation number does not prove
/// freshness or identify a key across vaults.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct KeyGeneration(NonZeroU64);

impl KeyGeneration {
    /// The first generation of a newly created vault key lineage.
    pub const INITIAL: Self = Self(NonZeroU64::MIN);

    /// Returns the ordinal without prescribing a persistent encoding.
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// Returns the ordinal for a candidate replacement key.
    ///
    /// Callers must persist the new key and generation together. This method
    /// does not rotate any keys or update vault state.
    ///
    /// # Errors
    ///
    /// Returns [`KeyGenerationError::Exhausted`] at the maximum ordinal.
    pub fn successor(self) -> Result<Self, KeyGenerationError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(KeyGenerationError::Exhausted)
    }
}

impl TryFrom<u64> for KeyGeneration {
    type Error = KeyGenerationError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        NonZeroU64::new(value)
            .map(Self)
            .ok_or(KeyGenerationError::Zero)
    }
}

/// A key generation value could not be constructed or advanced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum KeyGenerationError {
    /// The provided ordinal was zero.
    Zero,
    /// The ordinal has reached its upper bound.
    Exhausted,
}

impl fmt::Display for KeyGenerationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Zero => formatter.write_str("key generation must be positive"),
            Self::Exhausted => formatter.write_str("key generation has reached its upper bound"),
        }
    }
}

impl std::error::Error for KeyGenerationError {}

#[cfg(test)]
mod tests {
    use super::{KeyGeneration, KeyGenerationError};

    #[test]
    fn initial_generation_is_one() {
        assert_eq!(KeyGeneration::INITIAL.get(), 1);
    }

    #[test]
    fn zero_is_rejected() {
        assert_eq!(KeyGeneration::try_from(0), Err(KeyGenerationError::Zero));
    }

    #[test]
    fn successor_advances_without_changing_original() {
        let current = KeyGeneration::try_from(42).unwrap();
        let next = current.successor().unwrap();
        assert_eq!(current.get(), 42);
        assert_eq!(next.get(), 43);
        assert!(next > current);
    }

    #[test]
    fn maximum_generation_does_not_wrap() {
        let current = KeyGeneration::try_from(u64::MAX - 1).unwrap();
        let maximum = current.successor().unwrap();
        assert_eq!(maximum.get(), u64::MAX);
        assert_eq!(maximum.successor(), Err(KeyGenerationError::Exhausted));
    }
}
