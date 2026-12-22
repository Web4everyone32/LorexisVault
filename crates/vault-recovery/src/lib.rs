//! age v1 recovery packages for LorexisVault.
//!
//! [`encrypt_package`] and [`decrypt_package`] implement the v1 recovery
//! profile in `docs/security/RECOVERY_MODEL.md`: binary age v1 with exactly one
//! scrypt recipient at work factor 18, wrapping one standalone v1 SQLite
//! snapshot. The age format and its scrypt and STREAM constructions come from
//! the maintained `age` crate. This crate adds the profile restrictions, the
//! public header preflight from `vault-format`, and size bounds.
//!
//! [`export_vault`], [`verify_package`], and [`restore_vault`] combine those
//! packages with `vault-storage` and `vault-core`: export writes only from a
//! vault that unlocks and verifies, and restore re-keys into a new vault
//! identity at a destination that must not exist. [`find_work_dirs`] and
//! [`remove_work_dir`] find and remove the private working directories that
//! an interrupted export or restore leaves behind.

#[cfg(test)]
mod hybrid;
mod package;
mod transfer;
mod workdir;

pub use package::{RecoveryError, decrypt_package, encrypt_package};
pub use transfer::{PackageSummary, TransferError, export_vault, restore_vault, verify_package};
pub use workdir::{find_work_dirs, remove_work_dir};
#[doc(hidden)]
pub use workdir::{Stage, set_stage_hook_for_tests};
