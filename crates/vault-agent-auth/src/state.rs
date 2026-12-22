use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::approval::{Approval, ApprovalState};
use crate::capability::Capability;
use crate::constraints::Constraints;
use crate::grant::{Grant, validate_constraints};
use crate::identity::Identity;
use crate::ids::{AgentId, ApprovalId, GrantId, InstanceId, OperationDigest};
use crate::limits::Limits;
use crate::policy::{Call, Policy};
use crate::request::Request;
use crate::text::{DisplayName, OperationDescription};
use crate::time::Timestamp;

/// A stored identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityRecord {
    /// The identifier.
    pub id: AgentId,
    /// The display name.
    pub display_name: DisplayName,
    /// When it was created.
    pub created: Timestamp,
    /// When it expires, if ever.
    pub expires: Option<Timestamp>,
    /// Whether it is revoked.
    pub revoked: bool,
}

/// A stored grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRecord {
    /// The identifier.
    pub id: GrantId,
    /// The identity it belongs to.
    pub agent: AgentId,
    /// The capability.
    pub capability: Capability,
    /// The constraints.
    pub constraints: Constraints,
    /// When it was added.
    pub created: Timestamp,
    /// Allowed decisions given so far.
    pub uses: u32,
    /// Whether it is revoked.
    pub revoked: bool,
}

/// A stored approval record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRecord {
    /// The identifier, kept from the instance that issued it.
    pub id: ApprovalId,
    /// The identity that asked.
    pub agent: AgentId,
    /// The grant it belongs to.
    pub grant: GrantId,
    /// The operation digest.
    pub digest: OperationDigest,
    /// The operation, without approval context.
    pub operation: Request,
    /// The description shown to the user.
    pub description: OperationDescription,
    /// When it was requested.
    pub requested: Timestamp,
    /// When it expires.
    pub expires: Timestamp,
    /// Its state.
    pub state: ApprovalState,
}

/// A stored call in progress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallRecord {
    /// The sequence number, unique across every instance sharing the state.
    pub seq: u64,
    /// The instance that runs the call.
    pub instance: InstanceId,
    /// The identity.
    pub agent: AgentId,
    /// The grant that allowed it.
    pub grant: GrantId,
    /// When its lease ends.
    pub expires: Timestamp,
    /// Whether the kill switch or a clock reset interrupted it.
    pub interrupted: bool,
}

/// The complete storable state of a [`Policy`], as plain data.
///
/// Serialization is left to the persistence layer. See [`Policy`] on sharing
/// one state between processes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyState {
    /// The kill switch.
    pub kill_switch: bool,
    /// Saturating count of kill-switch engagements and clock resets.
    pub epoch: u64,
    /// The clock high-water mark.
    pub clock: Timestamp,
    /// The next grant identifier to assign; every stored grant's is lower.
    pub next_grant: u64,
    /// The next approval sequence number; every stored approval's is lower.
    pub next_approval: u64,
    /// The next call sequence number; every stored call's is lower.
    pub next_call: u64,
    /// Identities, revoked ones included.
    pub identities: Vec<IdentityRecord>,
    /// Grants, with use counts, revoked ones included.
    pub grants: Vec<GrantRecord>,
    /// Live approval records.
    pub approvals: Vec<ApprovalRecord>,
    /// Calls in progress, of every instance.
    pub calls: Vec<CallRecord>,
    /// Rate-log times per identity.
    pub rate_logs: Vec<(AgentId, Vec<Timestamp>)>,
}

/// Why a [`PolicyState`] was rejected. Carries no stored data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreError {
    /// The limits are unusable.
    InvalidLimits,
    /// A counter is zero.
    InvalidCounter,
    /// Two identities share an identifier.
    DuplicateIdentity,
    /// An identity's expiry is not after its creation.
    InvalidIdentity,
    /// Two grants share an identifier.
    DuplicateGrant,
    /// A grant identifier is zero or not below `next_grant`.
    GrantIdOutOfRange,
    /// A record names an identity that is not in the state.
    UnknownIdentity,
    /// An approval or call names a grant that is not in the state, or one of
    /// another identity.
    UnknownGrant,
    /// A grant's constraints are invalid for its capability, or its expiry is
    /// not after its creation.
    InvalidConstraints,
    /// A grant has more uses than its maximum.
    UsesAboveMax,
    /// Two approvals share an identifier or sequence number.
    DuplicateApproval,
    /// An approval sequence number is zero or not below `next_approval`.
    ApprovalIdOutOfRange,
    /// An approval's operation does not match its grant's capability, carries
    /// an approval context, or its expiry is not after its request time.
    InvalidApproval,
    /// Two calls share a sequence number.
    DuplicateCall,
    /// A call sequence number is zero or not below `next_call`.
    CallIdOutOfRange,
    /// A recorded time is later than the clock high-water mark.
    TimeAfterClock,
    /// Two rate logs name the same identity.
    InvalidRateLog,
}

impl fmt::Display for RestoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLimits => "limits are invalid",
            Self::InvalidCounter => "an identifier counter is zero",
            Self::DuplicateIdentity => "duplicate identity",
            Self::InvalidIdentity => "an identity's expiry is not after its creation",
            Self::DuplicateGrant => "duplicate grant",
            Self::GrantIdOutOfRange => "a grant identifier is out of range",
            Self::UnknownIdentity => "a record names an unknown identity",
            Self::UnknownGrant => "an approval or call names an unknown grant",
            Self::InvalidConstraints => "a grant's constraints are invalid",
            Self::UsesAboveMax => "a grant has more uses than its maximum",
            Self::DuplicateApproval => "duplicate approval",
            Self::ApprovalIdOutOfRange => "an approval identifier is out of range",
            Self::InvalidApproval => "an approval record is inconsistent",
            Self::DuplicateCall => "duplicate call",
            Self::CallIdOutOfRange => "a call sequence number is out of range",
            Self::TimeAfterClock => "a recorded time is later than the clock",
            Self::InvalidRateLog => "a rate log is inconsistent",
        })
    }
}

impl std::error::Error for RestoreError {}

impl Policy {
    /// Exports the storable state: everything except approvals that have
    /// expired and calls whose lease has ended.
    #[must_use]
    pub fn export_state(&self) -> PolicyState {
        let parts = self.parts();
        PolicyState {
            kill_switch: parts.kill_switch,
            epoch: parts.epoch,
            clock: parts.clock,
            next_grant: parts.next_grant,
            next_approval: parts.next_approval,
            next_call: parts.next_call,
            identities: parts
                .identities
                .values()
                .map(|identity| IdentityRecord {
                    id: identity.id(),
                    display_name: identity.display_name().clone(),
                    created: identity.created(),
                    expires: identity.expires(),
                    revoked: identity.is_revoked(),
                })
                .collect(),
            grants: parts
                .grants
                .values()
                .map(|grant| GrantRecord {
                    id: grant.id,
                    agent: grant.agent,
                    capability: grant.capability,
                    constraints: grant.constraints.clone(),
                    created: grant.created,
                    uses: grant.uses,
                    revoked: grant.revoked,
                })
                .collect(),
            approvals: parts
                .approvals
                .values()
                .filter(|approval| parts.clock < approval.expires)
                .map(|approval| ApprovalRecord {
                    id: approval.id,
                    agent: approval.agent,
                    grant: approval.grant,
                    digest: approval.digest,
                    operation: approval.operation.clone(),
                    description: approval.description.clone(),
                    requested: approval.requested,
                    expires: approval.expires,
                    state: approval.state,
                })
                .collect(),
            calls: parts
                .calls
                .iter()
                .filter(|(_, call)| parts.clock < call.expires)
                .map(|(seq, call)| CallRecord {
                    seq: *seq,
                    instance: call.instance,
                    agent: call.agent,
                    grant: call.grant,
                    expires: call.expires,
                    interrupted: call.interrupted,
                })
                .collect(),
            rate_logs: parts
                .rate_log
                .iter()
                .map(|(agent, log)| (*agent, log.clone()))
                .collect(),
        }
    }

    /// Restores a policy from stored state, after validating it. `instance` is
    /// the value this process chose at random when it started, the same for
    /// every restore, so that tokens it holds still match its stored calls.
    /// Restored approvals and calls keep their identifiers. Use counts are
    /// never reset, and no lease lasts longer than one call timeout from the
    /// stored clock.
    ///
    /// # Errors
    ///
    /// Returns a [`RestoreError`] for the first inconsistency found: invalid
    /// limits, zero counters, duplicate or out-of-range identifiers,
    /// references to unknown identities or grants, invalid constraints, uses
    /// above a grant's maximum, or inconsistent approvals, calls, or rate logs.
    /// After an administrator resets the clock, a future grant starts
    /// applying only when its creation time is reached.
    pub fn restore(
        limits: Limits,
        instance: InstanceId,
        state: PolicyState,
    ) -> Result<Self, RestoreError> {
        limits.validate().map_err(|_| RestoreError::InvalidLimits)?;
        if state.next_grant == 0 || state.next_approval == 0 || state.next_call == 0 {
            return Err(RestoreError::InvalidCounter);
        }
        let clock = state.clock;

        let mut identities = BTreeMap::new();
        for record in state.identities {
            let mut identity = Identity::new(
                record.id,
                record.display_name,
                record.created,
                record.expires,
            )
            .map_err(|_| RestoreError::InvalidIdentity)?;
            if record.revoked {
                identity.revoke();
            }
            if identities.insert(record.id, identity).is_some() {
                return Err(RestoreError::DuplicateIdentity);
            }
        }

        let mut grants = BTreeMap::new();
        for record in state.grants {
            if record.id.0 == 0 || record.id.0 >= state.next_grant {
                return Err(RestoreError::GrantIdOutOfRange);
            }
            if !identities.contains_key(&record.agent) {
                return Err(RestoreError::UnknownIdentity);
            }
            validate_constraints(record.capability, &record.constraints)
                .map_err(|_| RestoreError::InvalidConstraints)?;
            if record.constraints.expires <= record.created {
                return Err(RestoreError::InvalidConstraints);
            }
            if record
                .constraints
                .max_uses
                .is_some_and(|max| record.uses > max)
            {
                return Err(RestoreError::UsesAboveMax);
            }
            let grant = Grant {
                id: record.id,
                agent: record.agent,
                capability: record.capability,
                constraints: record.constraints,
                created: record.created,
                uses: record.uses,
                revoked: record.revoked,
            };
            if grants.insert(record.id, grant).is_some() {
                return Err(RestoreError::DuplicateGrant);
            }
        }

        let mut approvals = BTreeMap::new();
        let mut seqs = BTreeSet::new();
        for record in state.approvals {
            if record.id.seq == 0 || record.id.seq >= state.next_approval {
                return Err(RestoreError::ApprovalIdOutOfRange);
            }
            if !seqs.insert(record.id.seq) {
                return Err(RestoreError::DuplicateApproval);
            }
            if !identities.contains_key(&record.agent) {
                return Err(RestoreError::UnknownIdentity);
            }
            let grant = grants
                .get(&record.grant)
                .filter(|grant: &&Grant| grant.agent == record.agent)
                .ok_or(RestoreError::UnknownGrant)?;
            if record.operation.capability != grant.capability
                || record.operation.approval.is_some()
                || record.expires <= record.requested
            {
                return Err(RestoreError::InvalidApproval);
            }
            if record.requested > clock {
                return Err(RestoreError::TimeAfterClock);
            }
            let approval = Approval {
                id: record.id,
                agent: record.agent,
                grant: record.grant,
                digest: record.digest,
                operation: record.operation,
                description: record.description,
                requested: record.requested,
                expires: record.expires,
                state: record.state,
            };
            if approvals.insert(record.id, approval).is_some() {
                return Err(RestoreError::DuplicateApproval);
            }
        }

        let latest = clock.saturating_add(limits.call_timeout);
        let mut calls = BTreeMap::new();
        for record in state.calls {
            if record.seq == 0 || record.seq >= state.next_call {
                return Err(RestoreError::CallIdOutOfRange);
            }
            if !identities.contains_key(&record.agent) {
                return Err(RestoreError::UnknownIdentity);
            }
            if grants
                .get(&record.grant)
                .is_none_or(|grant: &Grant| grant.agent != record.agent)
            {
                return Err(RestoreError::UnknownGrant);
            }
            let call = Call {
                instance: record.instance,
                agent: record.agent,
                grant: record.grant,
                expires: record.expires.min(latest),
                interrupted: record.interrupted,
            };
            if calls.insert(record.seq, call).is_some() {
                return Err(RestoreError::DuplicateCall);
            }
        }

        let max_log = usize::try_from(limits.max_calls_per_window).unwrap_or(usize::MAX);
        let mut rate_log = BTreeMap::new();
        for (agent, log) in state.rate_logs {
            if !identities.contains_key(&agent) {
                return Err(RestoreError::UnknownIdentity);
            }
            if log.iter().any(|time| *time > clock) {
                return Err(RestoreError::TimeAfterClock);
            }
            // A tighter limit than when the log was written keeps the newest
            // entries, which is at least as restrictive.
            let mut log = log;
            log.sort_unstable();
            let excess = log.len().saturating_sub(max_log);
            log.drain(..excess);
            if rate_log.insert(agent, log).is_some() {
                return Err(RestoreError::InvalidRateLog);
            }
        }

        Ok(Self::from_parts(
            limits,
            instance,
            state.kill_switch,
            state.epoch,
            clock,
            state.next_grant,
            state.next_approval,
            state.next_call,
            identities,
            grants,
            approvals,
            calls,
            rate_log,
        ))
    }
}
