//! age v1 recovery packages for LorexisVault.
//!
//! [`encrypt_package`] and [`decrypt_package`] implement the v1 recovery
//! profile in `docs/security/RECOVERY_MODEL.md`: binary age v1 with exactly one
//! scrypt recipient at work factor 18, wrapping one standalone v1 SQLite
//! snapshot. The age format and its scrypt and STREAM constructions come from
//! the maintained `age` crate. This crate adds the profile restrictions, the
//! public header preflight from `vault-format`, and size bounds. Staging,
//! restore, and SQLite validation belong to the storage layer.

#[cfg(test)]
mod hybrid;
mod package;
mod transfer;

pub use package::{RecoveryError, decrypt_package, encrypt_package};
pub use transfer::{PackageSummary, TransferError, export_vault, restore_vault, verify_package};
