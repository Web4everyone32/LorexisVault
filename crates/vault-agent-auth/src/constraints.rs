use std::collections::BTreeSet;
use std::fmt;

use crate::capability::EntryField;
use crate::destination::Destination;
use crate::text::{Category, EntryRef, ParameterName, Tag};
use crate::time::Timestamp;

/// The constraints that narrow one grant.
///
/// # Defaults
///
/// The only mandatory constraint is the expiry. The others have these
/// meanings when not set:
///
/// | Constraint | Not set means |
/// | --- | --- |
/// | Entry selectors (references, tags, categories) | Any entry |
/// | Destinations | No destination is allowed; `credential.use` grants must set it |
/// | Parameters | Any parameter name the tool schema defines, except `tags` and `category` on updates; an empty set allows none |
/// | Fields | Results carry the handle and title only |
/// | Maximum uses | No count limit; the expiry still applies |
/// | Requires approval | No per-use approval |
///
/// Constraints that limit what leaves the vault (destinations and fields)
/// default to nothing; constraints that narrow which operations run default to
/// the whole of what the capability allows. An entry selector or destination
/// allowlist that is present must not be empty: it would be ambiguous between
/// "nothing" and "anything", so [`Policy::add_grant`](crate::Policy::add_grant)
/// rejects it. An empty parameter set is unambiguous and means that requests
/// may name no parameters.
///
/// # Matching
///
/// Within one selector kind, a match on any member suffices (an entry with any
/// one of the selected tags matches). Across kinds, every selector that is set
/// must match. A request must satisfy all constraints of a single grant;
/// constraints from different grants are never combined.
#[derive(Clone, PartialEq, Eq)]
pub struct Constraints {
    pub(crate) expires: Timestamp,
    pub(crate) entries: Option<BTreeSet<EntryRef>>,
    pub(crate) tags: Option<BTreeSet<Tag>>,
    pub(crate) categories: Option<BTreeSet<Category>>,
    pub(crate) destinations: Option<BTreeSet<Destination>>,
    pub(crate) parameters: Option<BTreeSet<ParameterName>>,
    pub(crate) fields: BTreeSet<EntryField>,
    pub(crate) max_uses: Option<u32>,
    pub(crate) requires_approval: bool,
}

impl Constraints {
    /// Constraints that expire at `expires` and are otherwise at their
    /// defaults.
    #[must_use]
    pub fn new(expires: Timestamp) -> Self {
        Self {
            expires,
            entries: None,
            tags: None,
            categories: None,
            destinations: None,
            parameters: None,
            fields: BTreeSet::new(),
            max_uses: None,
            requires_approval: false,
        }
    }

    /// Limits the grant to entries with one of these stable references.
    #[must_use]
    pub fn with_entries(mut self, entries: impl IntoIterator<Item = EntryRef>) -> Self {
        self.entries = Some(entries.into_iter().collect());
        self
    }

    /// Limits the grant to entries that carry at least one of these tags.
    #[must_use]
    pub fn with_tags(mut self, tags: impl IntoIterator<Item = Tag>) -> Self {
        self.tags = Some(tags.into_iter().collect());
        self
    }

    /// Limits the grant to entries in one of these categories.
    #[must_use]
    pub fn with_categories(mut self, categories: impl IntoIterator<Item = Category>) -> Self {
        self.categories = Some(categories.into_iter().collect());
        self
    }

    /// Allows exactly these destinations. Only `credential.use` grants accept
    /// a destination allowlist, and they require one.
    ///
    /// Every selected entry may be used at every listed destination: the
    /// grant is a cross product. To pair one credential with one destination,
    /// add one grant per pairing.
    #[must_use]
    pub fn with_destinations(
        mut self,
        destinations: impl IntoIterator<Item = Destination>,
    ) -> Self {
        self.destinations = Some(destinations.into_iter().collect());
        self
    }

    /// Allows requests to name only these parameters.
    ///
    /// An `entries.update` grant may change an entry's tags or category only
    /// if it names the `tags` or `category` parameter here and requires
    /// approval; [`Policy::add_grant`](crate::Policy::add_grant) rejects such a
    /// grant without the approval requirement.
    #[must_use]
    pub fn with_parameters(mut self, parameters: impl IntoIterator<Item = ParameterName>) -> Self {
        self.parameters = Some(parameters.into_iter().collect());
        self
    }

    /// Allows results to include these non-secret fields besides handle and
    /// title. Only capabilities that return entries accept fields.
    #[must_use]
    pub fn with_fields(mut self, fields: impl IntoIterator<Item = EntryField>) -> Self {
        self.fields = fields.into_iter().collect();
        self
    }

    /// Allows at most `max_uses` allowed decisions. Zero is rejected when the
    /// grant is added.
    #[must_use]
    pub const fn with_max_uses(mut self, max_uses: u32) -> Self {
        self.max_uses = Some(max_uses);
        self
    }

    /// Requires a separate approval for every use.
    #[must_use]
    pub const fn requiring_approval(mut self) -> Self {
        self.requires_approval = true;
        self
    }

    /// The expiry.
    #[must_use]
    pub const fn expires(&self) -> Timestamp {
        self.expires
    }

    /// The entry-reference selector, if set.
    #[must_use]
    pub const fn entries(&self) -> Option<&BTreeSet<EntryRef>> {
        self.entries.as_ref()
    }

    /// The tag selector, if set.
    #[must_use]
    pub const fn tags(&self) -> Option<&BTreeSet<Tag>> {
        self.tags.as_ref()
    }

    /// The category selector, if set.
    #[must_use]
    pub const fn categories(&self) -> Option<&BTreeSet<Category>> {
        self.categories.as_ref()
    }

    /// The destination allowlist, if set.
    #[must_use]
    pub const fn destinations(&self) -> Option<&BTreeSet<Destination>> {
        self.destinations.as_ref()
    }

    /// The allowed parameter names, if restricted.
    #[must_use]
    pub const fn parameters(&self) -> Option<&BTreeSet<ParameterName>> {
        self.parameters.as_ref()
    }

    /// The extra fields results may include.
    #[must_use]
    pub const fn fields(&self) -> &BTreeSet<EntryField> {
        &self.fields
    }

    /// The maximum number of uses, if limited.
    #[must_use]
    pub const fn max_uses(&self) -> Option<u32> {
        self.max_uses
    }

    /// Whether every use needs approval.
    #[must_use]
    pub const fn requires_approval(&self) -> bool {
        self.requires_approval
    }

    /// Whether any entry selector is set.
    #[must_use]
    pub const fn has_entry_selectors(&self) -> bool {
        self.entries.is_some() || self.tags.is_some() || self.categories.is_some()
    }
}

impl fmt::Debug for Constraints {
    /// Shows the expiry, flags, and selector sizes, never selector values.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Constraints")
            .field("expires", &self.expires)
            .field("entries", &self.entries.as_ref().map(BTreeSet::len))
            .field("tags", &self.tags.as_ref().map(BTreeSet::len))
            .field("categories", &self.categories.as_ref().map(BTreeSet::len))
            .field(
                "destinations",
                &self.destinations.as_ref().map(BTreeSet::len),
            )
            .field("parameters", &self.parameters.as_ref().map(BTreeSet::len))
            .field("fields", &self.fields)
            .field("max_uses", &self.max_uses)
            .field("requires_approval", &self.requires_approval)
            .finish()
    }
}
