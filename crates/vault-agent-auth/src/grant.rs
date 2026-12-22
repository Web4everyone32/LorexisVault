use std::collections::BTreeSet;

use crate::capability::Capability;
use crate::constraints::Constraints;
use crate::decision::ReasonCode;
use crate::ids::{AgentId, GrantId};
use crate::policy::AdminError;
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
    /// [`with_result_filter`](crate::Request::with_result_filter). Updates
    /// need no separate call: the engine checks both stored and resulting
    /// facts.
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
        check_shape(request)?;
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
        if capability == Capability::EntriesUpdate {
            self.check_update(request)?;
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
        if !request.searched.is_subset(&constraints.fields) {
            return Err(ReasonCode::SearchFieldNotAllowed);
        }
        Ok(())
    }

    /// The extra rules for `entries.update`: resulting facts are required,
    /// name the same entry, and are covered by the selectors; tags and
    /// category change only under a grant that names the parameter and
    /// requires approval.
    fn check_update(&self, request: &Request) -> Result<(), ReasonCode> {
        let resulting = request
            .resulting
            .as_ref()
            .ok_or(ReasonCode::ResultingEntryRequired)?;
        let stored = request.entry.as_ref().ok_or(ReasonCode::EntryRequired)?;
        if resulting.reference != stored.reference || self.entry_mismatch(resulting).is_some() {
            return Err(ReasonCode::ResultingEntryMismatch);
        }
        let retag = [
            (RETAG_TAGS, stored.tags != resulting.tags),
            (RETAG_CATEGORY, stored.category != resulting.category),
        ];
        for (name, changed) in retag {
            let requested = request.parameters.iter().any(|p| p.as_str() == name);
            if !changed && !requested {
                continue;
            }
            let granted = self.constraints.requires_approval
                && self
                    .constraints
                    .parameters
                    .as_ref()
                    .is_some_and(|set| set.iter().any(|p| p.as_str() == name));
            if !(requested && granted) {
                return Err(ReasonCode::RetagNotAllowed);
            }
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

/// The parameter that changes an entry's tags.
pub(crate) const RETAG_TAGS: &str = "tags";
/// The parameter that changes an entry's category.
pub(crate) const RETAG_CATEGORY: &str = "category";

/// Most members one selector, allowlist, or parameter set of a grant may have.
pub const MAX_SELECTOR_MEMBERS: usize = 256;
/// Most tags of one entry, as in `vault-core`, and most parameter names, that
/// a request may carry. Requests are stored with pending approvals.
pub const MAX_REQUEST_SET_MEMBERS: usize = 64;

/// Request-level rules that hold whatever the grant.
fn check_shape(request: &Request) -> Result<(), ReasonCode> {
    let capability = request.capability;
    let too_many_tags = [&request.entry, &request.resulting]
        .into_iter()
        .flatten()
        .any(|facts| facts.tags.len() > MAX_REQUEST_SET_MEMBERS);
    if too_many_tags || request.parameters.len() > MAX_REQUEST_SET_MEMBERS {
        return Err(ReasonCode::InvalidRequest);
    }
    if request.resulting.is_some() && capability != Capability::EntriesUpdate {
        return Err(ReasonCode::InvalidRequest);
    }
    if !request.searched.is_empty() && capability != Capability::EntriesSearch {
        return Err(ReasonCode::InvalidRequest);
    }
    if capability == Capability::EntriesCreate
        && request
            .entry
            .as_ref()
            .is_some_and(|facts| facts.reference.is_some())
    {
        return Err(ReasonCode::InvalidRequest);
    }
    Ok(())
}

/// Validates constraints for a capability, independent of time. Used when a
/// grant is added and when state is restored.
pub(crate) fn validate_constraints(
    capability: Capability,
    constraints: &Constraints,
) -> Result<(), AdminError> {
    if constraints.max_uses == Some(0) {
        return Err(AdminError::ZeroMaxUses);
    }
    let empty_selector = constraints.entries.as_ref().is_some_and(|s| s.is_empty())
        || constraints.tags.as_ref().is_some_and(|s| s.is_empty())
        || constraints
            .categories
            .as_ref()
            .is_some_and(|s| s.is_empty())
        || constraints
            .destinations
            .as_ref()
            .is_some_and(|s| s.is_empty());
    if empty_selector {
        return Err(AdminError::EmptySelector);
    }
    let sizes = [
        constraints.entries.as_ref().map(BTreeSet::len),
        constraints.tags.as_ref().map(BTreeSet::len),
        constraints.categories.as_ref().map(BTreeSet::len),
        constraints.destinations.as_ref().map(BTreeSet::len),
        constraints.parameters.as_ref().map(BTreeSet::len),
    ];
    if sizes
        .into_iter()
        .flatten()
        .any(|n| n > MAX_SELECTOR_MEMBERS)
    {
        return Err(AdminError::SelectorTooLarge);
    }
    if capability.uses_destinations() {
        if constraints.destinations.is_none() {
            return Err(AdminError::DestinationsRequired);
        }
    } else if constraints.destinations.is_some() {
        return Err(AdminError::ConstraintNotApplicable);
    }
    if constraints.has_entry_selectors() && !capability.accepts_entry_selectors() {
        return Err(AdminError::ConstraintNotApplicable);
    }
    if !constraints.fields.is_empty() && !capability.returns_entry_fields() {
        return Err(AdminError::ConstraintNotApplicable);
    }
    let names_retag = constraints.parameters.as_ref().is_some_and(|set| {
        set.iter()
            .any(|p| p.as_str() == RETAG_TAGS || p.as_str() == RETAG_CATEGORY)
    });
    if capability == Capability::EntriesUpdate && names_retag && !constraints.requires_approval {
        return Err(AdminError::RetagRequiresApproval);
    }
    Ok(())
}
