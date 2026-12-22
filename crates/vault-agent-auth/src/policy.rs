use std::collections::BTreeMap;
use std::fmt;

use crate::approval::{Approval, ApprovalState};
use crate::capability::Capability;
use crate::constraints::Constraints;
use crate::decision::{Decision, ReasonCode};
use crate::grant::Grant;
use crate::identity::Identity;
use crate::ids::{AgentId, ApprovalId, GrantId, OperationDigest};
use crate::limits::{LimitError, Limits};
use crate::request::Request;
use crate::text::OperationDescription;
use crate::time::Timestamp;

/// Why an administrator operation was refused. Carries no request data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminError {
    /// No identity has this identifier.
    UnknownIdentity,
    /// An identity with this identifier exists, possibly revoked. Identifiers
    /// are never reused.
    IdentityExists,
    /// The identity is revoked.
    IdentityRevoked,
    /// The identity has expired or is not yet valid.
    IdentityNotCurrent,
    /// No grant has this identifier.
    UnknownGrant,
    /// The grant is revoked.
    GrantRevoked,
    /// The grant's expiry is not after the time it is added.
    ExpiryNotInFuture,
    /// The grant would last longer than
    /// [`Limits::max_grant_lifetime`](crate::Limits::max_grant_lifetime).
    LifetimeTooLong,
    /// The grant's maximum number of uses is zero.
    ZeroMaxUses,
    /// An entry selector or destination allowlist is present but empty.
    EmptySelector,
    /// A `credential.use` grant has no destination allowlist.
    DestinationsRequired,
    /// A constraint does not apply to the capability: destinations on
    /// anything but `credential.use`, entry selectors on `vault.status`, or
    /// fields on a capability that returns no entries.
    ConstraintNotApplicable,
    /// No approval has this identifier.
    UnknownApproval,
    /// The approval has expired.
    ApprovalExpired,
    /// The approval was already approved or denied.
    ApprovalNotPending,
    /// The kill switch is set, so approvals cannot be given.
    KillSwitchEngaged,
    /// The engine has run out of identifiers.
    IdSpaceExhausted,
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownIdentity => "unknown agent identity",
            Self::IdentityExists => "agent identity already exists",
            Self::IdentityRevoked => "agent identity is revoked",
            Self::IdentityNotCurrent => "agent identity is expired or not yet valid",
            Self::UnknownGrant => "unknown grant",
            Self::GrantRevoked => "grant is revoked",
            Self::ExpiryNotInFuture => "grant expiry must be in the future",
            Self::LifetimeTooLong => "grant lifetime exceeds the configured maximum",
            Self::ZeroMaxUses => "grant maximum uses must be at least one",
            Self::EmptySelector => "grant selectors and allowlists must not be empty",
            Self::DestinationsRequired => "credential.use grants need a destination allowlist",
            Self::ConstraintNotApplicable => "a grant constraint does not apply to its capability",
            Self::UnknownApproval => "unknown approval",
            Self::ApprovalExpired => "approval has expired",
            Self::ApprovalNotPending => "approval was already answered",
            Self::KillSwitchEngaged => "agent access is disabled",
            Self::IdSpaceExhausted => "identifier space exhausted",
        })
    }
}

impl std::error::Error for AdminError {}

/// What a successful evaluation will commit.
enum Plan {
    Allow {
        grant: GrantId,
        approval: Option<ApprovalId>,
    },
    ExistingApproval {
        approval: ApprovalId,
        digest: OperationDigest,
    },
    NewApproval {
        grant: GrantId,
        digest: OperationDigest,
        description: OperationDescription,
    },
}

/// The authorization state: identities, grants, approvals, the kill switch,
/// limits, and per-identity call accounting.
///
/// # Who calls what
///
/// [`Policy::decide`], [`Policy::finish_call`], [`Policy::revalidate`], and
/// the read-only accessors are for the MCP server. Every other mutating
/// method ([`add_identity`](Policy::add_identity),
/// [`revoke_identity`](Policy::revoke_identity),
/// [`add_grant`](Policy::add_grant), [`revoke_grant`](Policy::revoke_grant),
/// [`approve`](Policy::approve), [`deny_approval`](Policy::deny_approval),
/// [`set_kill_switch`](Policy::set_kill_switch)) is for the LorexisVault
/// administrator surface and must never be reachable through an MCP tool.
#[derive(Clone, Debug)]
pub struct Policy {
    limits: Limits,
    kill_switch: bool,
    identities: BTreeMap<AgentId, Identity>,
    grants: BTreeMap<GrantId, Grant>,
    approvals: BTreeMap<ApprovalId, Approval>,
    next_grant: u64,
    next_approval: u64,
    in_flight: BTreeMap<AgentId, u32>,
    rate_log: BTreeMap<AgentId, Vec<Timestamp>>,
}

impl Default for Policy {
    fn default() -> Self {
        Self::with_valid_limits(Limits::default())
    }
}

impl Policy {
    /// An empty policy with these limits and the kill switch off.
    ///
    /// # Errors
    ///
    /// Returns a [`LimitError`] if the limits are unusable.
    pub fn new(limits: Limits) -> Result<Self, LimitError> {
        limits.validate()?;
        Ok(Self::with_valid_limits(limits))
    }

    const fn with_valid_limits(limits: Limits) -> Self {
        Self {
            limits,
            kill_switch: false,
            identities: BTreeMap::new(),
            grants: BTreeMap::new(),
            approvals: BTreeMap::new(),
            next_grant: 1,
            next_approval: 1,
            in_flight: BTreeMap::new(),
            rate_log: BTreeMap::new(),
        }
    }

    /// The limits.
    #[must_use]
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Whether the kill switch is set.
    #[must_use]
    pub const fn kill_switch(&self) -> bool {
        self.kill_switch
    }

    /// An identity by identifier.
    #[must_use]
    pub fn identity(&self, agent: &AgentId) -> Option<&Identity> {
        self.identities.get(agent)
    }

    /// Every identity, ordered by identifier.
    pub fn identities(&self) -> impl Iterator<Item = &Identity> {
        self.identities.values()
    }

    /// A grant by identifier.
    #[must_use]
    pub fn grant(&self, grant: GrantId) -> Option<&Grant> {
        self.grants.get(&grant)
    }

    /// Every grant, ordered by identifier.
    pub fn grants(&self) -> impl Iterator<Item = &Grant> {
        self.grants.values()
    }

    /// An approval record by identifier.
    #[must_use]
    pub fn approval(&self, approval: ApprovalId) -> Option<&Approval> {
        self.approvals.get(&approval)
    }

    /// Every approval record, ordered by identifier, for the approval
    /// surface.
    pub fn approvals(&self) -> impl Iterator<Item = &Approval> {
        self.approvals.values()
    }

    /// Calls in progress for an identity.
    #[must_use]
    pub fn in_flight(&self, agent: &AgentId) -> u32 {
        self.in_flight.get(agent).copied().unwrap_or(0)
    }

    // ----- Administrator surface -------------------------------------------

    /// Adds an identity. Administrator surface only.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::IdentityExists`] if the identifier is already
    /// used, even by a revoked identity.
    pub fn add_identity(&mut self, identity: Identity) -> Result<(), AdminError> {
        let id = identity.id();
        if self.identities.contains_key(&id) {
            return Err(AdminError::IdentityExists);
        }
        self.identities.insert(id, identity);
        Ok(())
    }

    /// Revokes an identity, effective from the next decision, and removes its
    /// approval records. The record stays so the identifier is never reused.
    /// Administrator surface only.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::UnknownIdentity`] if there is no such identity.
    pub fn revoke_identity(&mut self, agent: &AgentId) -> Result<(), AdminError> {
        let identity = self
            .identities
            .get_mut(agent)
            .ok_or(AdminError::UnknownIdentity)?;
        identity.revoke();
        self.approvals
            .retain(|_, approval| approval.agent != *agent);
        Ok(())
    }

    /// Validates and adds a grant, returning its identifier. `now` becomes its
    /// creation time. Administrator surface only.
    ///
    /// Callers parse capability strings with [`Capability::from_str`], which
    /// rejects unknown names.
    ///
    /// [`Capability::from_str`]: std::str::FromStr::from_str
    ///
    /// # Errors
    ///
    /// Returns an [`AdminError`] if the identity is unknown, revoked, or not
    /// current, if the expiry is not in the future or exceeds the maximum
    /// lifetime, if `max_uses` is zero, if a selector or allowlist is empty,
    /// if a `credential.use` grant has no destinations, or if a constraint
    /// does not apply to the capability.
    pub fn add_grant(
        &mut self,
        agent: AgentId,
        capability: Capability,
        constraints: Constraints,
        now: Timestamp,
    ) -> Result<GrantId, AdminError> {
        let identity = self
            .identities
            .get(&agent)
            .ok_or(AdminError::UnknownIdentity)?;
        if identity.is_revoked() {
            return Err(AdminError::IdentityRevoked);
        }
        if identity_status(identity, now).is_err() {
            return Err(AdminError::IdentityNotCurrent);
        }
        let lifetime = constraints
            .expires
            .checked_since(now)
            .filter(|lifetime| !lifetime.is_zero())
            .ok_or(AdminError::ExpiryNotInFuture)?;
        if lifetime > self.limits.max_grant_lifetime {
            return Err(AdminError::LifetimeTooLong);
        }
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
        let id = GrantId(self.next_grant);
        let next = self
            .next_grant
            .checked_add(1)
            .ok_or(AdminError::IdSpaceExhausted)?;
        self.next_grant = next;
        self.grants.insert(
            id,
            Grant {
                id,
                agent,
                capability,
                constraints,
                created: now,
                uses: 0,
                revoked: false,
            },
        );
        Ok(id)
    }

    /// Revokes a grant, effective from the next decision, and removes its
    /// approval records. Administrator surface only.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::UnknownGrant`] if there is no such grant.
    pub fn revoke_grant(&mut self, grant: GrantId) -> Result<(), AdminError> {
        let record = self
            .grants
            .get_mut(&grant)
            .ok_or(AdminError::UnknownGrant)?;
        record.revoked = true;
        self.approvals.retain(|_, approval| approval.grant != grant);
        Ok(())
    }

    /// Sets or clears the kill switch. Setting it deletes every approval
    /// record, so clearing it later revives none. Administrator surface only.
    pub fn set_kill_switch(&mut self, engaged: bool) {
        self.kill_switch = engaged;
        if engaged {
            self.approvals.clear();
        }
    }

    /// Approves a pending approval. The approval stays valid until its
    /// original expiry and is consumed by the next identical request.
    /// Administrator surface only.
    ///
    /// # Errors
    ///
    /// Returns an [`AdminError`] if the kill switch is set, the approval is
    /// unknown, expired, or already answered, or its identity or grant is
    /// revoked.
    pub fn approve(&mut self, approval: ApprovalId, now: Timestamp) -> Result<(), AdminError> {
        if self.kill_switch {
            return Err(AdminError::KillSwitchEngaged);
        }
        let record = self
            .approvals
            .get(&approval)
            .ok_or(AdminError::UnknownApproval)?;
        if !record.is_live(now) {
            return Err(AdminError::ApprovalExpired);
        }
        if record.state != ApprovalState::Pending {
            return Err(AdminError::ApprovalNotPending);
        }
        if self
            .identities
            .get(&record.agent)
            .is_none_or(Identity::is_revoked)
        {
            return Err(AdminError::IdentityRevoked);
        }
        if self.grants.get(&record.grant).is_none_or(|g| g.revoked) {
            return Err(AdminError::GrantRevoked);
        }
        if let Some(record) = self.approvals.get_mut(&approval) {
            record.state = ApprovalState::Approved;
        }
        Ok(())
    }

    /// Denies a pending approval. Identical requests are denied until it
    /// expires. Administrator surface only.
    ///
    /// # Errors
    ///
    /// Returns an [`AdminError`] if the approval is unknown, expired, or
    /// already answered.
    pub fn deny_approval(
        &mut self,
        approval: ApprovalId,
        now: Timestamp,
    ) -> Result<(), AdminError> {
        let record = self
            .approvals
            .get_mut(&approval)
            .ok_or(AdminError::UnknownApproval)?;
        if !record.is_live(now) {
            return Err(AdminError::ApprovalExpired);
        }
        if record.state != ApprovalState::Pending {
            return Err(AdminError::ApprovalNotPending);
        }
        record.state = ApprovalState::Denied;
        Ok(())
    }

    /// Removes expired approval records and rate-log entries that no longer
    /// count. [`Policy::decide`] does this itself whenever it changes state;
    /// calling it otherwise only reclaims memory.
    pub fn prune(&mut self, now: Timestamp) {
        self.approvals.retain(|_, approval| now < approval.expires);
        let window = self.limits.rate_window;
        self.rate_log.retain(|_, log| {
            log.retain(|time| time.saturating_add(window) > now);
            !log.is_empty()
        });
    }

    // ----- MCP server ------------------------------------------------------

    /// Decides one request at time `now`.
    ///
    /// Applies the specification's four checks in order and returns the first
    /// failure. When several grants for the capability exist, a grant that
    /// passes every check is chosen in this order: the lowest-numbered grant
    /// without an approval requirement; otherwise an approval-requiring grant
    /// that already holds an approval for this digest; otherwise the
    /// lowest-numbered approval-requiring grant. Grants are never combined.
    /// When every grant fails, the reason comes from the grant that got
    /// furthest (revoked, then not yet valid, then expired, then out of uses,
    /// then a constraint), the lowest-numbered on a tie.
    ///
    /// On [`Decision::Allow`] the engine records the grant use, a rate-limit
    /// slot, and a concurrency slot, and consumes the approval used; the
    /// caller must call [`Policy::finish_call`] when the operation ends. On
    /// [`Decision::ApprovalRequired`] it records a rate-limit slot and, if
    /// none exists, a pending approval. A denial changes nothing.
    ///
    /// Never panics; the same state, request, and time always give the same
    /// decision.
    pub fn decide(&mut self, request: &Request, now: Timestamp) -> Decision {
        match self.evaluate(request, now) {
            Ok(plan) => self.commit(request, now, plan),
            Err(reason) => Decision::Deny { reason },
        }
    }

    /// Releases the concurrency slot an allowed call took. Call it exactly
    /// once per [`Decision::Allow`], whatever the operation's outcome.
    ///
    /// Tracking is a per-identity count, not a per-call token: a call finished
    /// twice while other calls of the same identity are in progress frees one
    /// of their slots and so weakens the concurrency cap. Only a finish with no
    /// calls in progress is ignored.
    pub fn finish_call(&mut self, agent: &AgentId) {
        if let Some(count) = self.in_flight.get_mut(agent) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.in_flight.remove(agent);
            }
        }
    }

    /// Checks, between steps of a call in progress, that the kill switch is
    /// off and the identity and grant are still current. A call that fails
    /// this must stop after its current step. The grant's use count is not
    /// checked, because the call itself may have taken the last use.
    ///
    /// # Errors
    ///
    /// Returns the reason the call may no longer continue.
    pub fn revalidate(
        &self,
        agent: &AgentId,
        grant: GrantId,
        now: Timestamp,
    ) -> Result<(), ReasonCode> {
        if self.kill_switch {
            return Err(ReasonCode::KillSwitchEngaged);
        }
        self.check_identity(agent, now)?;
        let record = self
            .grants
            .get(&grant)
            .filter(|record| record.agent == *agent)
            .ok_or(ReasonCode::NoGrant)?;
        if record.revoked {
            return Err(ReasonCode::GrantRevoked);
        }
        if now < record.created {
            return Err(ReasonCode::GrantNotYetValid);
        }
        if now >= record.constraints.expires {
            return Err(ReasonCode::GrantExpired);
        }
        Ok(())
    }

    fn check_identity(&self, agent: &AgentId, now: Timestamp) -> Result<(), ReasonCode> {
        let identity = self
            .identities
            .get(agent)
            .ok_or(ReasonCode::UnknownIdentity)?;
        identity_status(identity, now)
    }

    fn rate_count(&self, agent: &AgentId, now: Timestamp) -> usize {
        let window = self.limits.rate_window;
        self.rate_log.get(agent).map_or(0, |log| {
            log.iter()
                .filter(|time| time.saturating_add(window) > now)
                .count()
        })
    }

    fn live_approvals(&self, agent: &AgentId, now: Timestamp) -> usize {
        self.approvals
            .values()
            .filter(|approval| approval.agent == *agent && approval.is_live(now))
            .count()
    }

    fn evaluate(&self, request: &Request, now: Timestamp) -> Result<Plan, ReasonCode> {
        let agent = request.agent;
        // Check 1: kill switch and identity.
        if self.kill_switch {
            return Err(ReasonCode::KillSwitchEngaged);
        }
        self.check_identity(&agent, now)?;

        // Check 2: one grant covering the request.
        let mut named = false;
        let mut furthest: Option<(u8, ReasonCode)> = None;
        let mut direct: Option<GrantId> = None;
        let mut needs_approval: Vec<GrantId> = Vec::new();
        for grant in self
            .grants
            .values()
            .filter(|g| g.agent == agent && g.capability == request.capability)
        {
            named = true;
            match grant
                .check_current(now)
                .and_then(|()| grant.check_constraints(request))
            {
                Ok(()) if grant.constraints.requires_approval => needs_approval.push(grant.id),
                Ok(()) => {
                    if direct.is_none() {
                        direct = Some(grant.id);
                    }
                }
                Err(reason) => {
                    let stage = failure_stage(reason);
                    if furthest.is_none_or(|(best, _)| stage > best) {
                        furthest = Some((stage, reason));
                    }
                }
            }
        }
        if !named {
            return Err(ReasonCode::NoGrant);
        }
        if direct.is_none() && needs_approval.is_empty() {
            return Err(furthest.map_or(ReasonCode::NoGrant, |(_, reason)| reason));
        }

        // Check 3: resource limits.
        let max_concurrent =
            usize::try_from(self.limits.max_concurrent_calls).unwrap_or(usize::MAX);
        let in_flight = usize::try_from(self.in_flight(&agent)).unwrap_or(usize::MAX);
        if in_flight >= max_concurrent {
            return Err(ReasonCode::ConcurrencyLimit);
        }
        let max_rate = usize::try_from(self.limits.max_calls_per_window).unwrap_or(usize::MAX);
        if self.rate_count(&agent, now) >= max_rate {
            return Err(ReasonCode::RateLimit);
        }

        // Check 4: approval.
        if let Some(grant) = direct {
            return Ok(Plan::Allow {
                grant,
                approval: None,
            });
        }
        let context = request
            .approval
            .as_ref()
            .ok_or(ReasonCode::OperationDigestRequired)?;
        let mut denied = false;
        let mut pending: Option<ApprovalId> = None;
        for grant in &needs_approval {
            for approval in self.approvals.values().filter(|a| {
                a.agent == agent
                    && a.capability == request.capability
                    && a.grant == *grant
                    && a.digest == context.digest
                    && a.is_live(now)
            }) {
                match approval.state {
                    ApprovalState::Approved => {
                        return Ok(Plan::Allow {
                            grant: *grant,
                            approval: Some(approval.id),
                        });
                    }
                    ApprovalState::Denied => denied = true,
                    ApprovalState::Pending => {
                        if pending.is_none() {
                            pending = Some(approval.id);
                        }
                    }
                }
            }
        }
        if denied {
            return Err(ReasonCode::ApprovalDenied);
        }
        if let Some(approval) = pending {
            return Ok(Plan::ExistingApproval {
                approval,
                digest: context.digest,
            });
        }
        let max_pending = usize::try_from(self.limits.max_pending_approvals).unwrap_or(usize::MAX);
        if self.live_approvals(&agent, now) >= max_pending {
            return Err(ReasonCode::PendingApprovalLimit);
        }
        let grant = needs_approval
            .first()
            .copied()
            .ok_or(ReasonCode::StateExhausted)?;
        Ok(Plan::NewApproval {
            grant,
            digest: context.digest,
            description: context.description.clone(),
        })
    }

    fn commit(&mut self, request: &Request, now: Timestamp, plan: Plan) -> Decision {
        let agent = request.agent;
        self.prune(now);
        match plan {
            Plan::Allow { grant, approval } => {
                let in_flight = self.in_flight(&agent).checked_add(1);
                let uses = self
                    .grants
                    .get(&grant)
                    .and_then(|record| record.uses.checked_add(1));
                let (Some(in_flight), Some(uses)) = (in_flight, uses) else {
                    return Decision::Deny {
                        reason: ReasonCode::StateExhausted,
                    };
                };
                if let Some(record) = self.grants.get_mut(&grant) {
                    record.uses = uses;
                }
                self.in_flight.insert(agent, in_flight);
                self.record_rate(agent, now);
                if let Some(approval) = approval {
                    self.approvals.remove(&approval);
                }
                Decision::Allow { grant }
            }
            Plan::ExistingApproval { approval, digest } => {
                self.record_rate(agent, now);
                Decision::ApprovalRequired { approval, digest }
            }
            Plan::NewApproval {
                grant,
                digest,
                description,
            } => {
                let Some(next) = self.next_approval.checked_add(1) else {
                    return Decision::Deny {
                        reason: ReasonCode::StateExhausted,
                    };
                };
                let id = ApprovalId(self.next_approval);
                self.next_approval = next;
                self.approvals.insert(
                    id,
                    Approval {
                        id,
                        agent,
                        capability: request.capability,
                        grant,
                        digest,
                        description,
                        requested: now,
                        expires: now.saturating_add(self.limits.approval_ttl),
                        state: ApprovalState::Pending,
                    },
                );
                self.record_rate(agent, now);
                Decision::ApprovalRequired {
                    approval: id,
                    digest,
                }
            }
        }
    }

    fn record_rate(&mut self, agent: AgentId, now: Timestamp) {
        self.rate_log.entry(agent).or_default().push(now);
    }
}

/// Whether an identity is current at `now`.
fn identity_status(identity: &Identity, now: Timestamp) -> Result<(), ReasonCode> {
    if identity.is_revoked() {
        return Err(ReasonCode::IdentityRevoked);
    }
    if now < identity.created() {
        return Err(ReasonCode::IdentityNotYetValid);
    }
    if identity.expires().is_some_and(|expires| now >= expires) {
        return Err(ReasonCode::IdentityExpired);
    }
    Ok(())
}

/// How far a grant got before failing, for choosing the reported reason.
const fn failure_stage(reason: ReasonCode) -> u8 {
    match reason {
        ReasonCode::GrantRevoked => 0,
        ReasonCode::GrantNotYetValid => 1,
        ReasonCode::GrantExpired => 2,
        ReasonCode::UsesExhausted => 3,
        _ => 4,
    }
}
