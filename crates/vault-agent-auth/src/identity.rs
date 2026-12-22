use std::fmt;

use crate::ids::AgentId;
use crate::text::DisplayName;
use crate::time::Timestamp;

/// An agent identity record, created by the user outside MCP.
///
/// The per-identity authentication token is deliberately not part of this
/// record: token checking belongs to the MCP server, which authenticates the
/// process before it builds any [`Request`](crate::Request).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    id: AgentId,
    display_name: DisplayName,
    created: Timestamp,
    expires: Option<Timestamp>,
    revoked: bool,
}

/// Why an identity record was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityError {
    /// The expiry is not after the creation time.
    ExpiryNotAfterCreation,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ExpiryNotAfterCreation => "identity expiry must be after its creation time",
        })
    }
}

impl std::error::Error for IdentityError {}

impl Identity {
    /// A new, unrevoked identity.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::ExpiryNotAfterCreation`] if `expires` is not
    /// later than `created`.
    pub fn new(
        id: AgentId,
        display_name: DisplayName,
        created: Timestamp,
        expires: Option<Timestamp>,
    ) -> Result<Self, IdentityError> {
        if expires.is_some_and(|expires| expires <= created) {
            return Err(IdentityError::ExpiryNotAfterCreation);
        }
        Ok(Self {
            id,
            display_name,
            created,
            expires,
            revoked: false,
        })
    }

    /// The identifier.
    #[must_use]
    pub const fn id(&self) -> AgentId {
        self.id
    }

    /// The display name. It is for people only and never used for
    /// authorization.
    #[must_use]
    pub const fn display_name(&self) -> &DisplayName {
        &self.display_name
    }

    /// When the identity was created.
    #[must_use]
    pub const fn created(&self) -> Timestamp {
        self.created
    }

    /// When the identity expires, if ever.
    #[must_use]
    pub const fn expires(&self) -> Option<Timestamp> {
        self.expires
    }

    /// Whether the identity has been revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    pub(crate) fn revoke(&mut self) {
        self.revoked = true;
    }
}
