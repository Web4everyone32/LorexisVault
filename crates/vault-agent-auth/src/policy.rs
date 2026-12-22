use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::approval::{Approval, ApprovalState};
use crate::capability::Capability;
use crate::constraints::Constraints;
use crate::decision::{CallToken, Decision, ReasonCode};
use crate::grant::{Grant, validate_constraints};
use crate::identity::Identity;
use crate::ids::{AgentId, ApprovalId, GrantId, InstanceId, OperationDigest};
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
    /// A selector, allowlist, or parameter set has more than
    /// [`MAX_SELECTOR_MEMBERS`](crate::MAX_SELECTOR_MEMBERS) members.
    SelectorTooLarge,
    /// A `credential.use` grant has no destination allowlist.
    DestinationsRequired,
    /// A constraint does not apply to the capability: destinations on
    /// anything but `credential.use`, entry selectors on `vault.status`, or
    /// fields on a capability that returns no entries.
    ConstraintNotApplicable,
    /// An `entries.update` grant names the `tags` or `category` parameter but
    /// does not require approval.
    RetagRequiresApproval,
    /// No approval has this identifier.
    UnknownApproval,
    /// The digest presented with an approval decision is not the approval's.
    DigestMismatch,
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
            Self::SelectorTooLarge => "a grant selector or allowlist has too many members",
            Self::DestinationsRequired => "credential.use grants need a destination allowlist",
            Self::ConstraintNotApplicable => "a grant constraint does not apply to its capability",
            Self::RetagRequiresApproval => {
                "update grants that change tags or category must require approval"
            }
            Self::UnknownApproval => "unknown approval",
            Self::DigestMismatch => "the operation digest does not match the approval",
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
        digest: Option<OperationDigest>,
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

/// One allowed call in progress.
#[derive(Debug)]
pub(crate) struct Call {
    pub(crate) instance: InstanceId,
    pub(crate) agent: AgentId,
    pub(crate) grant: GrantId,
    /// The end of the call's lease.
    pub(crate) expires: Timestamp,
    pub(crate) interrupted: bool,
}

/// The authorization state: identities, grants, approvals, the kill switch,
/// limits, the clock high-water mark, and per-identity call accounting.
///
/// # Who calls what
///
/// The MCP server reaches decisions only through an [`AgentGate`], borrowed
/// with [`Policy::gate`] for the one identity the server process
/// authenticated. The gate exposes only `decide`, `finish_call`, and
/// `revalidate`. Every other mutating method here ([`add_identity`],
/// [`revoke_identity`], [`add_grant`], [`revoke_grant`], [`approve`],
/// [`deny_approval`], [`set_kill_switch`], [`reset_clock`]) is for the
/// LorexisVault administrator surface and must never be reachable through an
/// MCP tool. The separation is by type, inside one process; it is not a
/// security boundary against code that holds the `Policy` itself.
///
/// [`add_identity`]: Policy::add_identity
/// [`revoke_identity`]: Policy::revoke_identity
/// [`add_grant`]: Policy::add_grant
/// [`revoke_grant`]: Policy::revoke_grant
/// [`approve`]: Policy::approve
/// [`deny_approval`]: Policy::deny_approval
/// [`set_kill_switch`]: Policy::set_kill_switch
/// [`reset_clock`]: Policy::reset_clock
///
/// # Time
///
/// The policy keeps a high-water mark of every time it has been given, by any
/// method, and uses the later of that mark and the supplied `now`. A clock
/// that moves backwards therefore never revives an expired grant or approval,
/// never frees rate-limit capacity, and never makes a record "not yet valid"
/// again. A clock that jumps far ahead fails closed: grants and approvals
/// expire, new grants are rejected as already expired, and the policy stays
/// that way after the clock returns. The administrator recovers with
/// [`Policy::reset_clock`] after confirming the system time.
///
/// # Several processes
///
/// The policy is plain in-memory state. Several server processes, and the
/// administrator surface, must share one stored state under an exclusive
/// lock held around load ([`Policy::restore`]), every decision or
/// administrator change, and save ([`Policy::export_state`]). Without that
/// lock, use counts, rate limits, and single-use approvals can be exceeded.
/// Each process picks one fresh [`InstanceId`] when it starts and restores with
/// it every time, so approval identifiers and call tokens never collide across
/// processes or runs, and a process recognizes its own tokens.
///
/// # Calls in progress
///
/// Calls in progress are part of the stored state, so the concurrency limit
/// counts the calls of every process and a kill switch set by one process
/// interrupts the calls of all. Each call holds a lease of
/// [`Limits::call_timeout`](crate::Limits::call_timeout). When the lease ends,
/// the slot is free again and [`AgentGate::revalidate`] fails, so a process
/// that dies cannot hold a slot for longer, and a call that outlives its lease
/// cannot continue beside the one that took its place.
///
/// `Policy` is deliberately not `Clone`, so a stale copy cannot keep deciding
/// after a revocation or kill switch.
#[derive(Debug)]
pub struct Policy {
    limits: Limits,
    instance: InstanceId,
    kill_switch: bool,
    epoch: u64,
    clock: Timestamp,
    identities: BTreeMap<AgentId, Identity>,
    grants: BTreeMap<GrantId, Grant>,
    approvals: BTreeMap<ApprovalId, Approval>,
    next_grant: u64,
    next_approval: u64,
    next_call: u64,
    calls: BTreeMap<u64, Call>,
    rate_log: BTreeMap<AgentId, Vec<Timestamp>>,
}

impl Policy {
    /// An empty policy.
    ///
    /// `kill_switch` is the switch's state from the vault's local
    /// configuration; pass it explicitly so a server never starts enabled by
    /// accident. `instance` is a fresh random value for this process run.
    ///
    /// # Errors
    ///
    /// Returns a [`LimitError`] if the limits are unusable.
    pub fn new(
        limits: Limits,
        kill_switch: bool,
        instance: InstanceId,
    ) -> Result<Self, LimitError> {
        limits.validate()?;
        Ok(Self::empty(limits, kill_switch, instance))
    }

    pub(crate) const fn empty(limits: Limits, kill_switch: bool, instance: InstanceId) -> Self {
        Self {
            limits,
            instance,
            kill_switch,
            epoch: 0,
            clock: Timestamp::EPOCH,
            identities: BTreeMap::new(),
            grants: BTreeMap::new(),
            approvals: BTreeMap::new(),
            next_grant: 1,
            next_approval: 1,
            next_call: 1,
            calls: BTreeMap::new(),
            rate_log: BTreeMap::new(),
        }
    }

    /// Borrows the decision interface for one authenticated identity.
    pub const fn gate(&mut self, agent: AgentId) -> AgentGate<'_> {
        AgentGate {
            policy: self,
            agent,
        }
    }

    /// The limits.
    #[must_use]
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }

    /// This instance's value.
    #[must_use]
    pub const fn instance(&self) -> InstanceId {
        self.instance
    }

    /// Whether the kill switch is set.
    #[must_use]
    pub const fn kill_switch(&self) -> bool {
        self.kill_switch
    }

    /// The clock high-water mark: the latest time the policy has seen.
    #[must_use]
    pub const fn clock(&self) -> Timestamp {
        self.clock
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

    /// Calls in progress for an identity, in every instance sharing the state,
    /// whose lease has not ended at the policy's clock.
    #[must_use]
    pub fn in_flight(&self, agent: &AgentId) -> usize {
        self.calls
            .values()
            .filter(|call| call.agent == *agent && self.clock < call.expires)
            .count()
    }

    /// Advances the high-water mark and returns the effective time.
    fn observe(&mut self, now: Timestamp) -> Timestamp {
        if now > self.clock {
            self.clock = now;
        }
        self.clock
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
    /// approval records (and no one else's). The record stays so the
    /// identifier is never reused. Administrator surface only.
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

    /// Validates and adds a grant, returning its identifier. The effective
    /// time becomes its creation time. Administrator surface only.
    ///
    /// Callers parse capability strings with [`Capability::from_str`], which
    /// rejects unknown names.
    ///
    /// For `credential.use`, every listed entry may be used at every listed
    /// destination. To pair one credential with one destination, add one grant
    /// per pairing.
    ///
    /// [`Capability::from_str`]: std::str::FromStr::from_str
    ///
    /// # Errors
    ///
    /// Returns an [`AdminError`] if the identity is unknown, revoked, or not
    /// current, if the expiry is not in the future or exceeds the maximum
    /// lifetime, if `max_uses` is zero, if a selector or allowlist is empty,
    /// if a `credential.use` grant has no destinations, if a constraint does
    /// not apply to the capability, or if an update grant names `tags` or
    /// `category` without requiring approval.
    pub fn add_grant(
        &mut self,
        agent: AgentId,
        capability: Capability,
        constraints: Constraints,
        now: Timestamp,
    ) -> Result<GrantId, AdminError> {
        let now = self.observe(now);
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
        validate_constraints(capability, &constraints)?;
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
    /// approval records (and no other grant's). Administrator surface only.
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

    /// Removes grants that are revoked or expired at the policy's clock and
    /// that no call in progress or approval refers to, and returns how many.
    /// Nothing else ever removes a grant. Identifiers are not reused.
    ///
    /// A removed grant cannot come back through [`Policy::reset_clock`], so
    /// confirm the clock first. Revoked identities stay, so that their
    /// identifiers are never reused. Administrator surface only.
    pub fn remove_ended_grants(&mut self, now: Timestamp) -> usize {
        let now = self.observe(now);
        self.prune_at(now);
        let referenced: BTreeSet<GrantId> = self
            .calls
            .values()
            .map(|call| call.grant)
            .chain(self.approvals.values().map(|approval| approval.grant))
            .collect();
        let before = self.grants.len();
        self.grants.retain(|id, grant| {
            referenced.contains(id) || !(grant.revoked || now >= grant.constraints.expires)
        });
        before.saturating_sub(self.grants.len())
    }

    /// Sets or clears the kill switch. Setting it deletes every approval
    /// record, so clearing it later revives none, and interrupts every call
    /// in progress: their next [`AgentGate::revalidate`] fails even if the
    /// switch has been cleared again. Administrator surface only.
    pub fn set_kill_switch(&mut self, engaged: bool) {
        self.kill_switch = engaged;
        if engaged {
            self.approvals.clear();
            self.interrupt_calls();
        }
    }

    /// Recovers from a clock that ran ahead. Administrator surface only.
    ///
    /// Sets the high-water mark to `now`, which may be earlier than the mark,
    /// deletes every approval record, clears the rate logs (whose times may lie
    /// in the false future), and interrupts calls in progress, whose leases end
    /// no later than one call timeout after `now`. Grants and
    /// identities keep their stored times and use counts, so a grant that only
    /// seemed expired during the excursion is valid again, and a grant added
    /// during the excursion is not yet valid; review grants afterwards. Call it
    /// only after confirming the system time.
    pub fn reset_clock(&mut self, now: Timestamp) {
        self.clock = now;
        self.approvals.clear();
        self.rate_log.clear();
        self.interrupt_calls();
        let latest = now.saturating_add(self.limits.call_timeout);
        for call in self.calls.values_mut() {
            call.expires = call.expires.min(latest);
        }
    }

    fn interrupt_calls(&mut self) {
        self.epoch = self.epoch.saturating_add(1);
        for call in self.calls.values_mut() {
            call.interrupted = true;
        }
    }

    /// Approves a pending approval. `digest` must be the digest the approval
    /// surface showed the user with it, so an identifier alone never approves
    /// anything. The approval stays valid until its original expiry and is
    /// consumed by the next identical request. Administrator surface only.
    ///
    /// # Errors
    ///
    /// Returns an [`AdminError`] if the kill switch is set, the approval is
    /// unknown, the digest differs, the approval is expired or already
    /// answered, or its identity or grant is revoked.
    pub fn approve(
        &mut self,
        approval: ApprovalId,
        digest: &OperationDigest,
        now: Timestamp,
    ) -> Result<(), AdminError> {
        let now = self.observe(now);
        if self.kill_switch {
            return Err(AdminError::KillSwitchEngaged);
        }
        let record = self
            .approvals
            .get(&approval)
            .ok_or(AdminError::UnknownApproval)?;
        if record.digest != *digest {
            return Err(AdminError::DigestMismatch);
        }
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
    /// Returns an [`AdminError`] if the approval is unknown, the digest
    /// differs, or the approval is expired or already answered.
    pub fn deny_approval(
        &mut self,
        approval: ApprovalId,
        digest: &OperationDigest,
        now: Timestamp,
    ) -> Result<(), AdminError> {
        let now = self.observe(now);
        let record = self
            .approvals
            .get_mut(&approval)
            .ok_or(AdminError::UnknownApproval)?;
        if record.digest != *digest {
            return Err(AdminError::DigestMismatch);
        }
        if !record.is_live(now) {
            return Err(AdminError::ApprovalExpired);
        }
        if record.state != ApprovalState::Pending {
            return Err(AdminError::ApprovalNotPending);
        }
        record.state = ApprovalState::Denied;
        Ok(())
    }

    /// Removes expired approval records, calls whose lease has ended, and
    /// rate-log entries that no longer count. Decisions do this themselves whenever they change state; calling
    /// it otherwise only reclaims memory.
    pub fn prune(&mut self, now: Timestamp) {
        let now = self.observe(now);
        self.prune_at(now);
    }

    fn prune_at(&mut self, now: Timestamp) {
        self.approvals.retain(|_, approval| now < approval.expires);
        self.calls.retain(|_, call| now < call.expires);
        let window = self.limits.rate_window;
        self.rate_log.retain(|_, log| {
            log.retain(|time| time.saturating_add(window) > now);
            !log.is_empty()
        });
    }

    // ----- Decisions (through AgentGate) -----------------------------------

    fn decide(&mut self, agent: AgentId, request: &Request, now: Timestamp) -> Decision {
        let now = self.observe(now);
        let (slot, outcome) = self.evaluate(agent, request, now);
        if slot {
            self.prune_at(now);
            self.rate_log.entry(agent).or_default().push(now);
        }
        match outcome {
            Ok(plan) => self.commit(agent, request, now, plan),
            Err(reason) => Decision::Deny { reason },
        }
    }

    fn finish_call(&mut self, agent: AgentId, call: CallToken) {
        if call.instance != self.instance {
            return;
        }
        if self
            .calls
            .get(&call.seq)
            .is_some_and(|record| record.instance == call.instance && record.agent == agent)
        {
            self.calls.remove(&call.seq);
        }
    }

    fn revalidate(
        &mut self,
        agent: AgentId,
        call: &CallToken,
        now: Timestamp,
    ) -> Result<(), ReasonCode> {
        let now = self.observe(now);
        if call.instance != self.instance {
            return Err(ReasonCode::CallUnknown);
        }
        let Some(record) = self.calls.get(&call.seq) else {
            // Finishing a call consumes its only token, so an issued call that
            // is gone was removed because its lease ended.
            return Err(if call.seq < self.next_call {
                ReasonCode::CallExpired
            } else {
                ReasonCode::CallUnknown
            });
        };
        if record.instance != call.instance || record.agent != agent {
            return Err(ReasonCode::CallUnknown);
        }
        if self.kill_switch {
            return Err(ReasonCode::KillSwitchEngaged);
        }
        if record.interrupted {
            return Err(ReasonCode::CallInterrupted);
        }
        if now >= record.expires {
            return Err(ReasonCode::CallExpired);
        }
        self.check_identity(&agent, now)?;
        let grant = self
            .grants
            .get(&record.grant)
            .filter(|grant| grant.agent == agent)
            .ok_or(ReasonCode::NoGrant)?;
        if grant.revoked {
            return Err(ReasonCode::GrantRevoked);
        }
        if now < grant.created {
            return Err(ReasonCode::GrantNotYetValid);
        }
        if now >= grant.constraints.expires {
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

    /// Returns whether the request takes a rate slot, and the plan or the
    /// reason for denial.
    fn evaluate(
        &self,
        agent: AgentId,
        request: &Request,
        now: Timestamp,
    ) -> (bool, Result<Plan, ReasonCode>) {
        // Identity, kill switch, and limits: no rate slot.
        if let Err(reason) = self.check_identity(&agent, now) {
            return (false, Err(reason));
        }
        if self.kill_switch {
            return (false, Err(ReasonCode::KillSwitchEngaged));
        }
        let max_concurrent =
            usize::try_from(self.limits.max_concurrent_calls).unwrap_or(usize::MAX);
        if self.in_flight(&agent) >= max_concurrent {
            return (false, Err(ReasonCode::ConcurrencyLimit));
        }
        let max_rate = usize::try_from(self.limits.max_calls_per_window).unwrap_or(usize::MAX);
        if self.rate_count(&agent, now) >= max_rate {
            return (false, Err(ReasonCode::RateLimit));
        }
        // From here every outcome takes a rate slot, so probing is bounded.
        (true, self.evaluate_grants(agent, request, now))
    }

    fn evaluate_grants(
        &self,
        agent: AgentId,
        request: &Request,
        now: Timestamp,
    ) -> Result<Plan, ReasonCode> {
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
        if let Some(grant) = direct {
            return Ok(Plan::Allow {
                grant,
                digest: request.approval.as_ref().map(|c| c.digest),
            });
        }
        if needs_approval.is_empty() {
            return Err(furthest.map_or(ReasonCode::NoGrant, |(_, reason)| reason));
        }
        let context = request
            .approval
            .as_ref()
            .ok_or(ReasonCode::OperationDigestRequired)?;

        let mut approved: Option<GrantId> = None;
        let mut denied = false;
        let mut mismatch = false;
        let mut pending: Option<ApprovalId> = None;
        for approval in self
            .approvals
            .values()
            .filter(|a| a.agent == agent && a.digest == context.digest && a.is_live(now))
        {
            let same = approval.operation.same_operation(request)
                && approval.description == context.description;
            if !same {
                mismatch = true;
                continue;
            }
            if !needs_approval.contains(&approval.grant) {
                continue;
            }
            match approval.state {
                ApprovalState::Approved => {
                    if approved.is_none() {
                        approved = Some(approval.grant);
                    }
                }
                ApprovalState::Denied => denied = true,
                ApprovalState::Pending => {
                    if pending.is_none() {
                        pending = Some(approval.id);
                    }
                }
            }
        }
        if mismatch {
            return Err(ReasonCode::ApprovalMismatch);
        }
        if denied {
            return Err(ReasonCode::ApprovalDenied);
        }
        if let Some(grant) = approved {
            return Ok(Plan::Allow {
                grant,
                digest: Some(context.digest),
            });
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

    fn commit(
        &mut self,
        agent: AgentId,
        request: &Request,
        now: Timestamp,
        plan: Plan,
    ) -> Decision {
        match plan {
            Plan::Allow { grant, digest } => {
                let next_call = self.next_call.checked_add(1);
                let uses = self
                    .grants
                    .get(&grant)
                    .and_then(|record| record.uses.checked_add(1));
                let (Some(next_call), Some(uses)) = (next_call, uses) else {
                    return Decision::Deny {
                        reason: ReasonCode::StateExhausted,
                    };
                };
                if let Some(record) = self.grants.get_mut(&grant) {
                    record.uses = uses;
                }
                let seq = self.next_call;
                self.next_call = next_call;
                self.calls.insert(
                    seq,
                    Call {
                        instance: self.instance,
                        agent,
                        grant,
                        expires: now.saturating_add(self.limits.call_timeout),
                        interrupted: false,
                    },
                );
                if let Some(digest) = digest {
                    // Any allowed call with this digest ends every approval
                    // record for it, so none is left over for reuse.
                    self.approvals
                        .retain(|_, a| !(a.agent == agent && a.digest == digest));
                }
                Decision::Allow {
                    grant,
                    call: CallToken {
                        instance: self.instance,
                        seq,
                    },
                }
            }
            Plan::ExistingApproval { approval, digest } => {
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
                let id = ApprovalId {
                    instance: self.instance,
                    seq: self.next_approval,
                };
                self.next_approval = next;
                self.approvals.insert(
                    id,
                    Approval {
                        id,
                        agent,
                        grant,
                        digest,
                        operation: request.operation(),
                        description,
                        requested: now,
                        expires: now.saturating_add(self.limits.approval_ttl),
                        state: ApprovalState::Pending,
                    },
                );
                Decision::ApprovalRequired {
                    approval: id,
                    digest,
                }
            }
        }
    }

    // ----- State export and restore ----------------------------------------

    pub(crate) const fn parts(&self) -> PolicyParts<'_> {
        PolicyParts {
            kill_switch: self.kill_switch,
            epoch: self.epoch,
            clock: self.clock,
            next_grant: self.next_grant,
            next_approval: self.next_approval,
            next_call: self.next_call,
            identities: &self.identities,
            grants: &self.grants,
            approvals: &self.approvals,
            calls: &self.calls,
            rate_log: &self.rate_log,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        limits: Limits,
        instance: InstanceId,
        kill_switch: bool,
        epoch: u64,
        clock: Timestamp,
        next_grant: u64,
        next_approval: u64,
        next_call: u64,
        identities: BTreeMap<AgentId, Identity>,
        grants: BTreeMap<GrantId, Grant>,
        approvals: BTreeMap<ApprovalId, Approval>,
        calls: BTreeMap<u64, Call>,
        rate_log: BTreeMap<AgentId, Vec<Timestamp>>,
    ) -> Self {
        let mut policy = Self {
            kill_switch,
            epoch,
            clock,
            next_grant,
            next_approval,
            next_call,
            identities,
            grants,
            approvals,
            calls,
            rate_log,
            ..Self::empty(limits, kill_switch, instance)
        };
        policy.prune_at(clock);
        policy
    }
}

/// Borrowed view of the stored parts of a policy, for export.
pub(crate) struct PolicyParts<'a> {
    pub(crate) kill_switch: bool,
    pub(crate) epoch: u64,
    pub(crate) clock: Timestamp,
    pub(crate) next_grant: u64,
    pub(crate) next_approval: u64,
    pub(crate) next_call: u64,
    pub(crate) identities: &'a BTreeMap<AgentId, Identity>,
    pub(crate) grants: &'a BTreeMap<GrantId, Grant>,
    pub(crate) approvals: &'a BTreeMap<ApprovalId, Approval>,
    pub(crate) calls: &'a BTreeMap<u64, Call>,
    pub(crate) rate_log: &'a BTreeMap<AgentId, Vec<Timestamp>>,
}

/// The decision interface for one authenticated identity, borrowed from a
/// [`Policy`] with [`Policy::gate`].
///
/// This is all an MCP server needs per call: [`decide`](AgentGate::decide),
/// [`revalidate`](AgentGate::revalidate) between steps, and
/// [`finish_call`](AgentGate::finish_call) at the end. It cannot change
/// grants, approvals, identities, or the kill switch.
#[derive(Debug)]
pub struct AgentGate<'a> {
    policy: &'a mut Policy,
    agent: AgentId,
}

impl AgentGate<'_> {
    /// The identity this gate decides for.
    #[must_use]
    pub const fn agent(&self) -> AgentId {
        self.agent
    }

    /// One of this identity's grants, for filtering results under the grant
    /// that allowed a call. Other identities' grants are not visible.
    #[must_use]
    pub fn grant(&self, grant: GrantId) -> Option<&Grant> {
        self.policy
            .grants
            .get(&grant)
            .filter(|record| record.agent == self.agent)
    }

    /// Decides one request at time `now`.
    ///
    /// Checks, in order, and returns the first failure:
    ///
    /// 1. the identity exists, is not revoked, and is current;
    /// 2. the kill switch is off;
    /// 3. the identity has fewer calls in progress than the concurrency limit;
    /// 4. the identity is under its rate limit;
    /// 5. one grant names the capability, is current, has uses left, and its
    ///    constraints match every parameter;
    /// 6. if that grant requires approval, an approved, unexpired record
    ///    exists for this identity, grant, digest, operation, and description.
    ///
    /// Every request that passes checks 1 to 4 takes a rate slot, whatever
    /// the outcome, so an agent cannot probe its grants without limit. A
    /// denial at checks 1 to 4 changes nothing except the clock.
    ///
    /// When several grants for the capability pass, the lowest-numbered grant
    /// without an approval requirement is chosen; otherwise an
    /// approval-requiring grant holding an approval for this operation;
    /// otherwise the lowest-numbered approval-requiring grant. Grants are
    /// never combined. When every grant fails, the reason comes from the grant
    /// that got furthest (revoked, then not yet valid, then expired, then out
    /// of uses, then a constraint), the lowest-numbered on a tie.
    ///
    /// On [`Decision::Allow`] the engine records the grant use, takes a
    /// concurrency slot held by the returned [`CallToken`], and removes every
    /// approval record of this identity with the request's digest. On
    /// [`Decision::ApprovalRequired`] it records a pending approval if none
    /// exists for this operation. An existing live record with the same
    /// digest but a different operation or description denies with
    /// [`ReasonCode::ApprovalMismatch`].
    ///
    /// Never panics; the same state, request, and time always give the same
    /// decision.
    pub fn decide(&mut self, request: &Request, now: Timestamp) -> Decision {
        self.policy.decide(self.agent, request, now)
    }

    /// Ends an allowed call and releases its concurrency slot. Call it exactly
    /// once per [`Decision::Allow`], whatever the operation's outcome. A token
    /// from another instance or another identity's gate changes nothing.
    pub fn finish_call(&mut self, call: CallToken) {
        self.policy.finish_call(self.agent, call);
    }

    /// Checks, between steps of a call in progress, that the call is known to
    /// this instance and identity, that the kill switch is off and has not
    /// been set since the call began, that the call's lease has not ended, and
    /// that the identity and grant are still current. A call that fails this must stop after its current
    /// step. The grant's use count is not checked, because the call itself
    /// may have taken the last use.
    ///
    /// # Errors
    ///
    /// Returns the reason the call may no longer continue.
    pub fn revalidate(&mut self, call: &CallToken, now: Timestamp) -> Result<(), ReasonCode> {
        self.policy.revalidate(self.agent, call, now)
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
