use std::fmt;

use crate::ids::{ApprovalId, GrantId, InstanceId, OperationDigest};

/// Proof that one allowed call is in progress.
///
/// Returned inside [`Decision::Allow`]. It is neither `Clone` nor `Copy`, so
/// each allowed call has exactly one. Pass it by reference to
/// [`AgentGate::revalidate`](crate::AgentGate::revalidate) between steps and
/// by value to [`AgentGate::finish_call`](crate::AgentGate::finish_call) when
/// the call ends, whatever its outcome. A token dropped without being finished
/// keeps its concurrency slot until the call's lease ends. A token from another policy instance matches nothing.
#[must_use = "an allowed call holds a concurrency slot until its token is finished"]
#[derive(Debug, PartialEq, Eq)]
pub struct CallToken {
    pub(crate) instance: InstanceId,
    pub(crate) seq: u64,
}

impl CallToken {
    /// The call's sequence number, unique across every instance sharing one
    /// state.
    #[must_use]
    pub const fn seq(&self) -> u64 {
        self.seq
    }
}

/// The outcome of [`AgentGate::decide`](crate::AgentGate::decide).
///
/// It carries identifiers only, never grant constraints, entry facts, or
/// destinations. `Debug` also omits the operation digest.
#[must_use = "a decision must be acted on; an allowed call's token must be finished"]
#[derive(PartialEq, Eq)]
pub enum Decision {
    /// The operation may run under this grant. The engine has already counted
    /// the use and taken a concurrency slot, which `call` holds.
    Allow {
        /// The grant that allowed the call. Look it up with
        /// [`Policy::grant`](crate::Policy::grant) to read the fields and
        /// entry selectors results must respect.
        grant: GrantId,
        /// The token for the call in progress.
        call: CallToken,
    },
    /// The operation must not run.
    Deny {
        /// Why, as a fixed code.
        reason: ReasonCode,
    },
    /// The operation needs the user's approval in a LorexisVault surface. A
    /// later identical request is allowed once the user approves it.
    ApprovalRequired {
        /// The pending approval, shown to the user.
        approval: ApprovalId,
        /// The operation digest the approval is bound to.
        digest: OperationDigest,
    },
}

impl Decision {
    /// Whether the decision allows the operation.
    #[must_use]
    pub const fn is_allow(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    /// The reason code for a denial, if this is one.
    #[must_use]
    pub const fn deny_reason(&self) -> Option<ReasonCode> {
        match self {
            Self::Deny { reason } => Some(*reason),
            _ => None,
        }
    }

    /// The allowing grant, if this is an allow.
    #[must_use]
    pub const fn grant(&self) -> Option<GrantId> {
        match self {
            Self::Allow { grant, .. } => Some(*grant),
            _ => None,
        }
    }

    /// The pending approval, if this asks for one.
    #[must_use]
    pub const fn approval(&self) -> Option<ApprovalId> {
        match self {
            Self::ApprovalRequired { approval, .. } => Some(*approval),
            _ => None,
        }
    }

    /// The call token, if this is an allow.
    #[must_use]
    pub fn into_call(self) -> Option<CallToken> {
        match self {
            Self::Allow { call, .. } => Some(call),
            _ => None,
        }
    }
}

impl fmt::Debug for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow { grant, call } => f
                .debug_struct("Allow")
                .field("grant", grant)
                .field("call", &call.seq)
                .finish(),
            Self::Deny { reason } => f.debug_struct("Deny").field("reason", reason).finish(),
            Self::ApprovalRequired { approval, .. } => f
                .debug_struct("ApprovalRequired")
                .field("approval", approval)
                .finish_non_exhaustive(),
        }
    }
}

macro_rules! reason_codes {
    ($($(#[$meta:meta])* $variant:ident => $code:literal, $class:literal;)*) => {
        /// A fixed reason for a denial or a limit failure.
        ///
        /// Codes never carry parameter values or vault data. The detailed
        /// code is for the audit log and the administrator only: it tells
        /// which constraint failed, so returning it to an agent would let the
        /// agent map grants. Agents receive only
        /// [`ReasonCode::mcp_error_code`]. There is deliberately no `Display`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum ReasonCode {
            $($(#[$meta])* $variant,)*
        }

        impl ReasonCode {
            /// Every reason code, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// The stable audit-log code, such as `no_grant`. Audit and
            /// administrator use only; never return it to an agent.
            #[must_use]
            pub const fn audit_code(self) -> &'static str {
                match self {
                    $(Self::$variant => $code,)*
                }
            }

            /// The only code the server returns to an agent: `denied` or
            /// `limit_exceeded`.
            #[must_use]
            pub const fn mcp_error_code(self) -> &'static str {
                match self {
                    $(Self::$variant => $class,)*
                }
            }
        }
    };
}

reason_codes! {
    /// The kill switch is set.
    KillSwitchEngaged => "kill_switch_engaged", "denied";
    /// No identity has the request's identifier.
    UnknownIdentity => "unknown_identity", "denied";
    /// The identity is revoked.
    IdentityRevoked => "identity_revoked", "denied";
    /// The identity's creation time is after the supplied time.
    IdentityNotYetValid => "identity_not_yet_valid", "denied";
    /// The identity has expired.
    IdentityExpired => "identity_expired", "denied";
    /// No grant of the identity names the capability.
    NoGrant => "no_grant", "denied";
    /// Every grant for the capability is revoked.
    GrantRevoked => "grant_revoked", "denied";
    /// The grant's creation time is after the supplied time.
    GrantNotYetValid => "grant_not_yet_valid", "denied";
    /// The grant has expired.
    GrantExpired => "grant_expired", "denied";
    /// The grant has no uses left.
    UsesExhausted => "uses_exhausted", "denied";
    /// The capability or the grant's entry selectors need entry facts, or a
    /// result-filter promise, that the request lacks.
    EntryRequired => "entry_required", "denied";
    /// The entry's reference is not selected by the grant.
    EntryNotAllowed => "entry_not_allowed", "denied";
    /// The entry carries none of the grant's tags.
    TagNotAllowed => "tag_not_allowed", "denied";
    /// The entry's category is not selected by the grant.
    CategoryNotAllowed => "category_not_allowed", "denied";
    /// A `credential.use` request names no destination.
    DestinationRequired => "destination_required", "denied";
    /// The destination is not on the grant's allowlist.
    DestinationNotAllowed => "destination_not_allowed", "denied";
    /// The request names a parameter the grant does not allow.
    ParameterNotAllowed => "parameter_not_allowed", "denied";
    /// The request asks for an entry field the grant does not allow.
    FieldNotAllowed => "field_not_allowed", "denied";
    /// The identity has the maximum number of calls in progress.
    ConcurrencyLimit => "concurrency_limit", "limit_exceeded";
    /// The identity has reached its rate limit.
    RateLimit => "rate_limit", "limit_exceeded";
    /// The identity has the maximum number of pending approvals.
    PendingApprovalLimit => "pending_approval_limit", "limit_exceeded";
    /// The grant requires approval and the request has no approval context.
    OperationDigestRequired => "operation_digest_required", "denied";
    /// The user denied an approval for this operation and it has not expired.
    ApprovalDenied => "approval_denied", "denied";
    /// The request is malformed for its capability: resulting entry facts on
    /// anything but an update, searched fields on anything but a search, a
    /// create naming an entry that already exists, or more tags or parameters
    /// than [`MAX_REQUEST_SET_MEMBERS`](crate::MAX_REQUEST_SET_MEMBERS).
    InvalidRequest => "invalid_request", "denied";
    /// An update names no resulting entry facts.
    ResultingEntryRequired => "resulting_entry_required", "denied";
    /// An update's resulting facts name a different entry, or are not covered
    /// by the grant's selectors.
    ResultingEntryMismatch => "resulting_entry_mismatch", "denied";
    /// An update changes or names tags or category without a grant that names
    /// that parameter explicitly and requires approval.
    RetagNotAllowed => "retag_not_allowed", "denied";
    /// A search matches a field the grant does not allow.
    SearchFieldNotAllowed => "search_field_not_allowed", "denied";
    /// An approval exists for this digest but for a different operation or
    /// description.
    ApprovalMismatch => "approval_mismatch", "denied";
    /// A call token belongs to another policy instance or identity, or was
    /// never issued from this state.
    CallUnknown => "call_unknown", "denied";
    /// The kill switch was set after the call began.
    CallInterrupted => "call_interrupted", "denied";
    /// The engine has run out of identifiers. Never expected in practice.
    StateExhausted => "state_exhausted", "denied";
    /// The call's lease, one call timeout long, has ended.
    CallExpired => "call_expired", "limit_exceeded";
    /// A result has more items than allowed. Returned by result checks, never
    /// by `decide`.
    ResultTooManyItems => "result_too_many_items", "limit_exceeded";
    /// A serialized result is larger than allowed. Returned by result checks,
    /// never by `decide`.
    ResultTooLarge => "result_too_large", "limit_exceeded";
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn codes_are_unique_snake_case() {
        let mut seen = BTreeSet::new();
        for code in ReasonCode::ALL {
            let text = code.audit_code();
            assert!(seen.insert(text), "duplicate {text}");
            assert!(
                text.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{text}"
            );
            assert!(matches!(code.mcp_error_code(), "denied" | "limit_exceeded"));
        }
    }
}
