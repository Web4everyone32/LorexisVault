//! Core library for LorexisVault.
//!
//! Domain values and authenticated vault state. [`UnlockedVault`] exists only
//! after the passphrase slot, manifest, and visible record rows authenticate.
//! [`Entry`] is the versioned credential encoding that clients store as record
//! contents.
//! Durable storage of staged snapshots belongs to a later storage layer.

mod entry;
mod key_generation;
mod passphrase;
mod password;
mod vault;

pub use entry::{
    CustomField, CustomFieldKind, DuplicateGroups, ENTRY_SIZE_BUCKETS, ENTRY_VERSION, Entry,
    EntryError, EntryField, LEGACY_ENTRY_VERSION, MAX_CATEGORY_BYTES, MAX_CUSTOM_FIELD_NAME_CHARS,
    MAX_CUSTOM_FIELD_VALUE_BYTES, MAX_CUSTOM_FIELDS, MAX_ENTRY_BYTES, MAX_NOTES_BYTES,
    MAX_PASSWORD_BYTES, MAX_PASSWORD_HISTORY, MAX_TAG_BYTES, MAX_TAGS, MAX_TITLE_CHARS,
    MAX_URL_BYTES, MAX_USERNAME_BYTES, PasswordChange, PasswordHistoryItem, duplicate_groups,
    normalized_host, padded_len,
};
pub use key_generation::{KeyGeneration, KeyGenerationError};
pub use passphrase::{
    MAX_PASSPHRASE_WORDS, MIN_PASSPHRASE_WORDS, MIN_WORDLIST_LEN, PassphraseError,
    generate_passphrase, generate_passphrase_with, passphrase_entropy_bits,
};
pub use password::{
    DEFAULT_GENERATED_LENGTH, MAX_GENERATED_LENGTH, MIN_GENERATED_LENGTH, PasswordClasses,
    PasswordError, generate_password,
};
pub use vault::{KdfProfile, RecordContents, Staged, UnlockedVault, VaultError};
#[doc(hidden)]
pub use vault::{open_object, seal_object};
