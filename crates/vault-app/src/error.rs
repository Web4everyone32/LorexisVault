//! Errors shown to the user. They never contain a secret, an entry title or a
//! full path.

use std::fmt;

use serde::Serialize;

/// A stable code that the interface maps to its own wording.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ErrorCode {
    /// The operation needs an unlocked vault.
    Locked,
    /// No vault, package or destination has been chosen.
    NothingChosen,
    /// The passphrase is wrong, or the vault header was altered. The two
    /// cannot be told apart.
    WrongPassphrase,
    /// The recovery passphrase is wrong or the package was altered.
    WrongRecoveryPassphrase,
    /// A new passphrase is too short or too long.
    WeakPassphrase,
    /// The entry no longer exists.
    NotFound,
    /// Another program changed the vault. It has been reloaded; the change
    /// that was being saved was not applied.
    Conflict,
    /// Another program holds the vault file.
    Busy,
    /// A file dialog of this application is already open.
    DialogOpen,
    /// A file already exists at the destination.
    AlreadyExists,
    /// The file is not a vault or package this version can open.
    UnsupportedFile,
    /// Stored data failed authentication or decoding.
    Damaged,
    /// A field is missing, too long or malformed. `field` names it.
    InvalidInput,
    /// Reading or writing a file failed.
    Io,
    /// The operating system clipboard refused the operation.
    Clipboard,
    /// Anything else.
    Internal,
}

/// An error with its code and, for [`ErrorCode::InvalidInput`], the field.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppError {
    pub code: ErrorCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<&'static str>,
}

impl AppError {
    #[must_use]
    pub const fn new(code: ErrorCode) -> Self {
        Self { code, field: None }
    }

    #[must_use]
    pub const fn invalid(field: &'static str) -> Self {
        Self {
            code: ErrorCode::InvalidInput,
            field: Some(field),
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.field {
            Some(field) => write!(f, "{:?} ({field})", self.code),
            None => write!(f, "{:?}", self.code),
        }
    }
}

impl std::error::Error for AppError {}
