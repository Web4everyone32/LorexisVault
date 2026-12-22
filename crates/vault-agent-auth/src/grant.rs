use crate::capability::Capability;
use crate::constraints::Constraints;
use crate::decision::ReasonCode;
use crate::ids::{AgentId, GrantId};
use crate::request::{EntryFacts, Request};
use crate::time::Timestamp;

/// One capability given to one identity, with its constraints and use count.
///
/// Grants are created only through
/// [`Policy::add_grant`](crate::Policy::add_grant), which validates them.
/// `Debug` shows constraint shapes, not selector values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub(crate) id: GrantId,
    pub(crate) agent: AgentId,
    pub(crate) capability: Capability,
    pub(crate) constraints: Constraints,
    pub(crate) created: Timestamp,
    pub(crate) uses: u32,
    pub(crate) revoked: bool,
}

impl Grant {
    /// The identifier.
    #[must_use]
    pub const fn id(&self) -> GrantId {
        self.id
    }

    /// The identity it belongs to.
    #[must_use]
    pub const fn agent(&self) -> AgentId {
        self.agent
    }

    /// The capability it gives.
    #[must_use]
    pub const fn capability(&self) -> Capability {
        self.capability
    }

    /// Its constraints.
    #[must_use]
    pub const fn constraints(&self) -> &Constraints {
        &self.constraints
    }

    /// When it was added.
    #[must_use]
    pub const fn created(&self) -> Timestamp {
        self.created
    }

    /// How many allowed decisions it has given.
    #[must_use]
    pub const fn uses(&self) -> u32 {
        self.uses
    }

    /// Uses left, or `None` if the grant has no use limit.
    #[must_use]
    pub fn uses_remaining(&self) -> Option<u32> {
        self.constraints
            .max_uses
            .map(|max| max.saturating_sub(self.uses))
    }

    /// Whether it has been revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Whether the grant's entry selectors admit an entry with these facts.
    ///
    /// The server uses this to filter list and search results under a grant
    /// that allowed a request made
    /// [`with_result_filter`](crate::Request::with_result_filter).
    #[must_use]
    pub fn covers_entry(&self, facts: &EntryFacts) -> bool {
        self.entry_mismatch(facts).is_none()
    }

    /// Revocation, validity period, and use count, in that order.
    pub(crate) fn check_current(&self, now: Timestamp) -> Result<(), ReasonCode> {
        if self.revoked {
            return Err(ReasonCode::GrantRevoked);
        }
        if now < self.created {
            return Err(ReasonCode::GrantNotYetValid);
        }
        if now >= self.constraints.expires {
            return Err(ReasonCode::GrantExpired);
        }
        if self.uses_remaining() == Some(0) {
            return Err(ReasonCode::UsesExhausted);
        }
        Ok(())
    }

    /// Whether every constraint matches the request's parameters.
    pub(crate) fn check_constraints(&self, request: &Request) -> Result<(), ReasonCode> {
        let constraints = &self.constraints;
        let capability = request.capability;
        // A list or search under entry selectors is allowed only if the
        // server promises to filter every result, whatever else the request
        // names: the engine never sees the results.
        if capability.returns_many_entries()
            && constraints.has_entry_selectors()
            && !request.result_filter
        {
            return Err(ReasonCode::EntryRequired);
        }
        match &request.entry {
            Some(facts) => {
                // Single-entry capabilities act on an existing entry.
                if capability.requires_entry() && facts.reference.is_none() {
                    return Err(ReasonCode::EntryRequired);
                }
                if let Some(reason) = self.entry_mismatch(facts) {
                    return Err(reason);
                }
            }
            None => {
                let filtered = capability.returns_many_entries() && request.result_filter;
                if capability.requires_entry() || (constraints.has_entry_selectors() && !filtered) {
                    return Err(ReasonCode::EntryRequired);
                }
            }
        }
        match &request.destination {
            Some(destination) => {
                let allowed = constraints
                    .destinations
                    .as_ref()
                    .is_some_and(|allowlist| allowlist.contains(destination));
                if !allowed {
                    return Err(ReasonCode::DestinationNotAllowed);
                }
            }
            None => {
                if capability.uses_destinations() {
                    return Err(ReasonCode::DestinationRequired);
                }
            }
        }
        if let Some(allowed) = &constraints.parameters
            && !request.parameters.is_subset(allowed)
        {
            return Err(ReasonCode::ParameterNotAllowed);
        }
        if !request.fields.is_subset(&constraints.fields) {
            return Err(ReasonCode::FieldNotAllowed);
        }
        Ok(())
    }

    fn entry_mismatch(&self, facts: &EntryFacts) -> Option<ReasonCode> {
        let constraints = &self.constraints;
        if let Some(references) = &constraints.entries {
            let selected = facts
                .reference
                .as_ref()
                .is_some_and(|reference| references.contains(reference));
            if !selected {
                return Some(ReasonCode::EntryNotAllowed);
            }
        }
        if let Some(tags) = &constraints.tags
            && tags.is_disjoint(&facts.tags)
        {
            return Some(ReasonCode::TagNotAllowed);
        }
        if let Some(categories) = &constraints.categories {
            let selected = facts
                .category
                .as_ref()
                .is_some_and(|category| categories.contains(category));
            if !selected {
                return Some(ReasonCode::CategoryNotAllowed);
            }
        }
        None
    }
}
