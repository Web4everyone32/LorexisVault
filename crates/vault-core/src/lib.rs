//! Core library for LorexisVault.
//!
//! Domain values and authenticated vault state. [`UnlockedVault`] exists only
//! after the passphrase slot, manifest, and visible record rows authenticate.
//! Durable storage of staged snapshots belongs to a later storage layer.

mod key_generation;
mod vault;

pub use key_generation::{KeyGeneration, KeyGenerationError};
pub use vault::{KdfProfile, RecordContents, Staged, UnlockedVault, VaultError};
#[doc(hidden)]
pub use vault::{open_object, seal_object};
