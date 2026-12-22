use std::fmt;
use std::str::FromStr;

/// One operation an agent may be granted, from the capability table in the
/// specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    /// `entries.list`: list entries.
    EntriesList,
    /// `entries.search`: search visible fields.
    EntriesSearch,
    /// `entries.inspect`: read one entry's non-secret fields.
    EntriesInspect,
    /// `entries.create`: create an entry.
    EntriesCreate,
    /// `entries.update`: change an entry.
    EntriesUpdate,
    /// `entries.trash`: move an entry to the trash.
    EntriesTrash,
    /// `generate.password`: generate a password into a new or existing entry;
    /// the value is stored, never returned.
    GeneratePassword,
    /// `credential.use`: a server-side operation that uses a credential for an
    /// allowlisted destination (Phase 27). A grant allows every selected entry
    /// at every listed destination; use one grant per entry and destination
    /// pairing to keep credentials apart.
    CredentialUse,
    /// `vault.status`: lock state and counts.
    VaultStatus,
}

impl Capability {
    /// Every capability, in declaration order.
    pub const ALL: [Self; 9] = [
        Self::EntriesList,
        Self::EntriesSearch,
        Self::EntriesInspect,
        Self::EntriesCreate,
        Self::EntriesUpdate,
        Self::EntriesTrash,
        Self::GeneratePassword,
        Self::CredentialUse,
        Self::VaultStatus,
    ];

    /// The stable capability string, such as `entries.list`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EntriesList => "entries.list",
            Self::EntriesSearch => "entries.search",
            Self::EntriesInspect => "entries.inspect",
            Self::EntriesCreate => "entries.create",
            Self::EntriesUpdate => "entries.update",
            Self::EntriesTrash => "entries.trash",
            Self::GeneratePassword => "generate.password",
            Self::CredentialUse => "credential.use",
            Self::VaultStatus => "vault.status",
        }
    }

    /// Whether every request for this capability must name one existing
    /// entry ([`Request::with_entry`](crate::Request::with_entry)).
    #[must_use]
    pub const fn requires_entry(self) -> bool {
        matches!(
            self,
            Self::EntriesInspect | Self::EntriesUpdate | Self::EntriesTrash | Self::CredentialUse
        )
    }

    /// Whether results return entries, so that a grant may name extra
    /// [`EntryField`]s to include.
    #[must_use]
    pub const fn returns_entry_fields(self) -> bool {
        matches!(
            self,
            Self::EntriesList | Self::EntriesSearch | Self::EntriesInspect
        )
    }

    /// Whether results can contain many entries, so that a request may carry
    /// the server's promise to filter every result through the grant's entry
    /// selectors ([`Request::with_result_filter`](crate::Request::with_result_filter)).
    #[must_use]
    pub const fn returns_many_entries(self) -> bool {
        matches!(self, Self::EntriesList | Self::EntriesSearch)
    }

    /// Whether a grant for this capability may carry entry selectors.
    #[must_use]
    pub const fn accepts_entry_selectors(self) -> bool {
        !matches!(self, Self::VaultStatus)
    }

    /// Whether a grant for this capability may, and must, carry a destination
    /// allowlist.
    #[must_use]
    pub const fn uses_destinations(self) -> bool {
        matches!(self, Self::CredentialUse)
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The string is not exactly one of the capability strings. Carries no part
/// of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseCapabilityError;

impl fmt::Display for ParseCapabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown capability")
    }
}

impl std::error::Error for ParseCapabilityError {}

impl FromStr for Capability {
    type Err = ParseCapabilityError;

    /// Parses an exact, lowercase capability string. Case variants, padding,
    /// and unknown names are errors; nothing is ignored.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|capability| capability.as_str() == value)
            .ok_or(ParseCapabilityError)
    }
}

/// A non-secret entry field that a grant allows results to include, beyond
/// the handle and title that every entry result carries.
///
/// The set is closed: passwords, notes, hidden custom fields, usernames, and
/// password history can never be named.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryField {
    /// `category`.
    Category,
    /// `tags`.
    Tags,
    /// `host`: the normalized host of the entry's URL, without path or query.
    Host,
    /// `created`: the creation time.
    Created,
    /// `modified`: the last modification time.
    Modified,
}

impl EntryField {
    /// Every field, in declaration order.
    pub const ALL: [Self; 5] = [
        Self::Category,
        Self::Tags,
        Self::Host,
        Self::Created,
        Self::Modified,
    ];

    /// The stable field string, such as `host`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Category => "category",
            Self::Tags => "tags",
            Self::Host => "host",
            Self::Created => "created",
            Self::Modified => "modified",
        }
    }
}

impl fmt::Display for EntryField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The string is not exactly one of the entry field strings. Carries no part
/// of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseEntryFieldError;

impl fmt::Display for ParseEntryFieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown or disallowed entry field")
    }
}

impl std::error::Error for ParseEntryFieldError {}

impl FromStr for EntryField {
    type Err = ParseEntryFieldError;

    /// Parses an exact, lowercase field string. Secret fields such as
    /// `password` and `notes` are not fields of this type and are errors.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|field| field.as_str() == value)
            .ok_or(ParseEntryFieldError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_round_trip_and_parse_strictly() {
        for capability in Capability::ALL {
            assert_eq!(capability.as_str().parse(), Ok(capability));
            assert_eq!(capability.to_string(), capability.as_str());
        }
        for bad in [
            "",
            "entries",
            "Entries.List",
            "entries.list ",
            " entries.list",
            "entries.list\0",
            "entries.*",
            "*",
            "entries.read",
            "credential.use.any",
            "vault_status",
        ] {
            assert_eq!(
                bad.parse::<Capability>(),
                Err(ParseCapabilityError),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn entry_fields_exclude_secrets() {
        for field in EntryField::ALL {
            assert_eq!(field.as_str().parse(), Ok(field));
        }
        for bad in [
            "password", "notes", "username", "history", "totp", "Host", "url",
        ] {
            assert_eq!(
                bad.parse::<EntryField>(),
                Err(ParseEntryFieldError),
                "{bad}"
            );
        }
    }
}
