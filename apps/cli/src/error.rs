//! Exit codes and the mapping from typed library failures to fixed messages.
//!
//! Messages are written here rather than forwarded from libraries, so they
//! never carry secrets, record contents, or engine diagnostics.

use vault_core::{EntryError, VaultError};
use vault_recovery::{RecoveryError, TransferError};
use vault_storage::StorageError;

/// The command succeeded.
pub const OK: u8 = 0;
/// A runtime, file, or vault error.
pub const RUNTIME: u8 = 1;
/// Invalid arguments, or malformed or missing input: an empty or over-long
/// new passphrase, a mismatched confirmation, a malformed recovery
/// passphrase, or unread standard input lines.
pub const USAGE: u8 = 2;
/// The passphrase did not unlock the vault.
pub const AUTH: u8 = 3;
/// The target already exists, or the vault changed during the command.
pub const CONFLICT: u8 = 4;
/// The vault or entry does not exist.
pub const NOT_FOUND: u8 = 5;

/// A failure with its exit code and a message safe to print.
#[derive(Debug)]
pub struct CliError {
    pub code: u8,
    pub message: String,
}

impl CliError {
    pub fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn runtime(message: impl Into<String>) -> Self {
        Self::new(RUNTIME, message)
    }

    /// A usage error with a detail that must not contain user input.
    pub fn usage(detail: impl AsRef<str>) -> Self {
        Self::new(
            USAGE,
            format!(
                "Unsupported arguments: {}. Run lvault --help for usage.",
                detail.as_ref()
            ),
        )
    }

    /// The generic usage error for unrecognized input.
    pub fn unsupported() -> Self {
        Self::new(USAGE, "Unsupported arguments. Run lvault --help for usage.")
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(NOT_FOUND, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(CONFLICT, message)
    }
}

impl From<VaultError> for CliError {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::UnlockFailed | VaultError::InvalidPassphrase => Self::new(
                AUTH,
                "could not unlock the vault: wrong passphrase or damaged key data",
            ),
            VaultError::Conflict => Self::conflict(
                "the vault changed while this command ran; nothing was written, retry the command",
            ),
            VaultError::RecordNotFound => Self::not_found("entry not found"),
            VaultError::IntegrityFailure => Self::runtime("vault integrity check failed"),
            VaultError::Format(_) => Self::runtime("vault data is malformed or unsupported"),
            VaultError::TooManyRecords => Self::runtime("the vault entry limit is reached"),
            VaultError::GenerationExhausted => Self::runtime("the key generation cannot advance"),
            VaultError::Crypto(_) => Self::runtime("a cryptographic operation failed"),
            _ => Self::runtime("vault operation failed"),
        }
    }
}

impl From<StorageError> for CliError {
    fn from(error: StorageError) -> Self {
        match error {
            StorageError::AlreadyExists => {
                Self::conflict("a file or journal already exists at the destination")
            }
            StorageError::NotFound => Self::not_found("vault file not found"),
            StorageError::Conflict => Self::conflict(
                "the vault changed while this command ran; nothing was written, retry the command",
            ),
            StorageError::WrongFormat => Self::runtime("the file is not a LorexisVault vault"),
            StorageError::UnsupportedVersion => {
                Self::runtime("the vault format version is not supported")
            }
            StorageError::InvalidSchema => {
                Self::runtime("the vault database schema is not the v1 schema")
            }
            StorageError::Busy => Self::runtime("the vault is locked by another process"),
            StorageError::Format(_) => Self::runtime("the vault file is malformed"),
            StorageError::Io(kind) => Self::runtime(format!("file system error: {kind}")),
            StorageError::Sqlite(code) => Self::runtime(format!("storage engine error {code}")),
            StorageError::ReservedName => Self::new(
                USAGE,
                "the destination name is reserved (it looks like a SQLite sidecar or a temporary file)",
            ),
            StorageError::UnexpectedSidecar => Self::runtime(
                "a -wal or -shm file sits next to the vault; move it away after checking what created it",
            ),
            StorageError::TooLarge => Self::runtime(
                "the change would make the vault larger than 1 GiB; nothing was written",
            ),
            _ => Self::runtime("storage operation failed"),
        }
    }
}

impl From<RecoveryError> for CliError {
    fn from(error: RecoveryError) -> Self {
        match error {
            RecoveryError::DecryptionFailed => Self::new(
                AUTH,
                "could not decrypt the recovery package: wrong recovery passphrase or a damaged package",
            ),
            RecoveryError::InvalidPassphrase => Self::new(
                USAGE,
                "the recovery passphrase must be 1 to 1024 bytes of UTF-8",
            ),
            RecoveryError::TooLarge => {
                Self::runtime("the vault is too large for a recovery package")
            }
            RecoveryError::Format(_) => {
                Self::runtime("the file is not a supported LorexisVault recovery package")
            }
            RecoveryError::Io(kind) => {
                Self::runtime(format!("could not read or write a file: {kind}"))
            }
            _ => Self::runtime("the recovery package could not be processed"),
        }
    }
}

impl From<TransferError> for CliError {
    fn from(error: TransferError) -> Self {
        match error {
            TransferError::AlreadyExists => {
                Self::conflict("a file already exists at the destination")
            }
            TransferError::Recovery(error) => error.into(),
            TransferError::Storage(error) => error.into(),
            TransferError::Vault(error) => error.into(),
            TransferError::Io(kind) => {
                Self::runtime(format!("could not read or write a file: {kind}"))
            }
            _ => Self::runtime("the recovery operation failed"),
        }
    }
}

impl From<EntryError> for CliError {
    fn from(error: EntryError) -> Self {
        match error {
            EntryError::InvalidField(field) => Self::usage(format!("invalid {field} value")),
            EntryError::TooManyTags => Self::usage("too many tags"),
            EntryError::TooLarge => Self::new(
                USAGE,
                "the entry would exceed the 64 KiB limit; nothing was changed",
            ),
            EntryError::TooManyCustomFields => Self::new(
                USAGE,
                "an entry holds at most 32 custom fields; nothing was changed",
            ),
            _ => Self::runtime("a vault record is not a supported credential entry"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::EntryField;
    use vault_format::FormatError;

    #[test]
    fn vault_errors_map_to_documented_codes() {
        let cases = [
            (VaultError::UnlockFailed, AUTH),
            (VaultError::InvalidPassphrase, AUTH),
            (VaultError::Conflict, CONFLICT),
            (VaultError::RecordNotFound, NOT_FOUND),
            (VaultError::IntegrityFailure, RUNTIME),
            (VaultError::Format(FormatError::Malformed), RUNTIME),
            (VaultError::TooManyRecords, RUNTIME),
            (VaultError::GenerationExhausted, RUNTIME),
        ];
        for (error, code) in cases {
            assert_eq!(CliError::from(error).code, code, "{error:?}");
        }
    }

    #[test]
    fn storage_errors_map_to_documented_codes() {
        let cases = [
            (StorageError::AlreadyExists, CONFLICT),
            (StorageError::Conflict, CONFLICT),
            (StorageError::NotFound, NOT_FOUND),
            (StorageError::WrongFormat, RUNTIME),
            (StorageError::UnsupportedVersion, RUNTIME),
            (StorageError::InvalidSchema, RUNTIME),
            (StorageError::Busy, RUNTIME),
            (StorageError::Format(FormatError::Malformed), RUNTIME),
            (
                StorageError::Io(std::io::ErrorKind::PermissionDenied),
                RUNTIME,
            ),
            (StorageError::Sqlite(11), RUNTIME),
            (StorageError::ReservedName, USAGE),
        ];
        for (error, code) in cases {
            assert_eq!(CliError::from(error).code, code, "{error:?}");
        }
    }

    #[test]
    fn reserved_names_are_described_without_listing_suffixes() {
        let message = CliError::from(StorageError::ReservedName).message;
        assert_eq!(
            message,
            "the destination name is reserved (it looks like a SQLite sidecar or a temporary file)"
        );
    }

    #[test]
    fn recovery_errors_map_to_documented_codes() {
        let cases = [
            (RecoveryError::DecryptionFailed, AUTH),
            (RecoveryError::InvalidPassphrase, USAGE),
            (RecoveryError::TooLarge, RUNTIME),
            (RecoveryError::Io(std::io::ErrorKind::NotFound), RUNTIME),
        ];
        for (error, code) in cases {
            assert_eq!(CliError::from(error).code, code, "{error:?}");
        }
        assert_eq!(
            CliError::from(TransferError::Recovery(RecoveryError::InvalidPassphrase)).code,
            USAGE
        );
        // A malformed vault passphrase stays an authentication failure.
        assert_eq!(
            CliError::from(TransferError::Vault(VaultError::InvalidPassphrase)).code,
            AUTH
        );
    }

    #[test]
    fn entry_errors_map_to_usage_or_runtime() {
        assert_eq!(
            CliError::from(EntryError::InvalidField(EntryField::Title)).code,
            USAGE
        );
        assert_eq!(CliError::from(EntryError::TooManyTags).code, USAGE);
        assert_eq!(CliError::from(EntryError::Truncated).code, RUNTIME);
        for error in [EntryError::TooLarge, EntryError::TooManyCustomFields] {
            let mapped = CliError::from(error);
            assert_eq!(mapped.code, USAGE, "{error:?}");
            assert!(mapped.message.contains("nothing was changed"));
            assert!(!mapped.message.contains("Unsupported arguments"));
        }
        assert!(
            CliError::from(EntryError::TooLarge)
                .message
                .contains("64 KiB")
        );
        assert_eq!(
            CliError::from(EntryError::InvalidField(EntryField::CustomFieldName)).code,
            USAGE
        );
        assert_eq!(
            CliError::from(EntryError::UnsortedCustomFields).code,
            RUNTIME
        );
    }
}
