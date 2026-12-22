//! Core library for LorexisVault.
//!
//! Domain values and authenticated vault state. [`UnlockedVault`] exists only
//! after the passphrase slot, manifest, and visible record rows authenticate.
//! [`Entry`] is the versioned credential encoding that clients store as record
//! contents.
//! Durable storage of staged snapshots belongs to a later storage layer.

mod entry;
mod key_generation;
mod vault;

pub use entry::{
    ENTRY_VERSION, Entry, EntryError, EntryField, MAX_ENTRY_BYTES, MAX_NOTES_BYTES,
    MAX_PASSWORD_BYTES, MAX_TAG_BYTES, MAX_TAGS, MAX_TITLE_CHARS, MAX_URL_BYTES,
    MAX_USERNAME_BYTES,
};
pub use key_generation::{KeyGeneration, KeyGenerationError};
pub use vault::{KdfProfile, RecordContents, Staged, UnlockedVault, VaultError};
#[doc(hidden)]
pub use vault::{open_object, seal_object};
