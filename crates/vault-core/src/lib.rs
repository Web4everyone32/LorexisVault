//! Core library for LorexisVault.
//!
//! Domain values for vault operations. An unlocked session will require
//! successful vault authentication. Storage and session APIs are still planned.

mod key_generation;

pub use key_generation::{KeyGeneration, KeyGenerationError};
