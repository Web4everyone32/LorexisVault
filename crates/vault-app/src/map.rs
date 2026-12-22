//! Mapping from library failures to the codes shown to the user. Library
//! messages and paths are dropped here.

use vault_core::{PasswordError, VaultError};
use vault_format::FormatError;
use vault_recovery::{RecoveryError, TransferError};
use vault_storage::StorageError;

use crate::{AppError, ErrorCode};

/// The primary SQLite result code for a corrupt database file.
const SQLITE_CORRUPT: i32 = 11;

fn format_code(error: FormatError) -> ErrorCode {
    match error {
        FormatError::Truncated
        | FormatError::WrongFormat
        | FormatError::UnsupportedVersion
        | FormatError::UnsupportedAlgorithm => ErrorCode::UnsupportedFile,
        _ => ErrorCode::Damaged,
    }
}

/// An invalid passphrase counts as a wrong one: new passphrases are checked
/// before any vault operation.
impl From<VaultError> for AppError {
    fn from(error: VaultError) -> Self {
        Self::new(match error {
            VaultError::UnlockFailed | VaultError::InvalidPassphrase => ErrorCode::WrongPassphrase,
            VaultError::Format(error) => format_code(error),
            VaultError::IntegrityFailure => ErrorCode::Damaged,
            VaultError::Conflict => ErrorCode::Conflict,
            VaultError::RecordNotFound => ErrorCode::NotFound,
            _ => ErrorCode::Internal,
        })
    }
}

/// A missing file is an I/O failure: [`ErrorCode::NotFound`] is about entries.
impl From<StorageError> for AppError {
    fn from(error: StorageError) -> Self {
        Self::new(match error {
            StorageError::AlreadyExists => ErrorCode::AlreadyExists,
            StorageError::WrongFormat
            | StorageError::UnsupportedVersion
            | StorageError::InvalidSchema
            | StorageError::UnexpectedSidecar => ErrorCode::UnsupportedFile,
            StorageError::Conflict => ErrorCode::Conflict,
            StorageError::Busy => ErrorCode::Busy,
            StorageError::Format(error) => format_code(error),
            StorageError::Sqlite(code) if code & 0xff == SQLITE_CORRUPT => ErrorCode::Damaged,
            StorageError::NotFound
            | StorageError::Io(_)
            | StorageError::Sqlite(_)
            | StorageError::TooLarge => ErrorCode::Io,
            StorageError::ReservedName => return Self::invalid("destination"),
            _ => ErrorCode::Internal,
        })
    }
}

impl From<RecoveryError> for AppError {
    fn from(error: RecoveryError) -> Self {
        Self::new(match error {
            RecoveryError::InvalidPassphrase | RecoveryError::DecryptionFailed => {
                ErrorCode::WrongRecoveryPassphrase
            }
            RecoveryError::Format(_) | RecoveryError::TooLarge => ErrorCode::UnsupportedFile,
            RecoveryError::Io(_) => ErrorCode::Io,
            _ => ErrorCode::Internal,
        })
    }
}

impl From<TransferError> for AppError {
    fn from(error: TransferError) -> Self {
        match error {
            TransferError::AlreadyExists => Self::new(ErrorCode::AlreadyExists),
            TransferError::Recovery(error) => error.into(),
            TransferError::Storage(error) => error.into(),
            TransferError::Vault(error) => error.into(),
            TransferError::Io(_) => Self::new(ErrorCode::Io),
            _ => Self::new(ErrorCode::Internal),
        }
    }
}

impl From<PasswordError> for AppError {
    fn from(error: PasswordError) -> Self {
        match error {
            PasswordError::InvalidLength => Self::invalid("length"),
            PasswordError::NoClasses => Self::invalid("classes"),
            _ => Self::new(ErrorCode::Internal),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_file_is_not_a_missing_entry() {
        assert_eq!(AppError::from(StorageError::NotFound).code, ErrorCode::Io);
        assert_eq!(
            AppError::from(VaultError::RecordNotFound).code,
            ErrorCode::NotFound
        );
    }

    #[test]
    fn the_two_passphrases_are_told_apart() {
        assert_eq!(
            AppError::from(TransferError::Vault(VaultError::UnlockFailed)).code,
            ErrorCode::WrongPassphrase
        );
        assert_eq!(
            AppError::from(TransferError::Recovery(RecoveryError::DecryptionFailed)).code,
            ErrorCode::WrongRecoveryPassphrase
        );
    }
}
