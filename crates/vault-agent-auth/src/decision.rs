use std::fmt;

use crate::ids::{ApprovalId, GrantId, OperationDigest};

/// The outcome of [`Policy::decide`](crate::Policy::decide).
///
/// It carries identifiers only, never grant constraints, entry facts, or
/// destinations, so it is safe to log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// The operation may run under this grant. The engine has already counted
    /// the use and taken a concurrency slot; the caller must call
    /// [`Policy::finish_call`](crate::Policy::finish_call) when it ends.
    Allow {
        /// The grant that allowed the call. Look it up with
        /// [`Policy::grant`](crate::Policy::grant) to read the fields and
        /// entry selectors results must respect.
        grant: GrantId,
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
}

macro_rules! reason_codes {
    ($($(#[$meta:meta])* $variant:ident => $code:literal, $class:literal;)*) => {
        /// A fixed reason for a denial or a limit failure.
        ///
        /// Codes never carry parameter values or vault data. Their strings are
        /// stable and suitable for the audit log.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum ReasonCode {
            $($(#[$meta])* $variant,)*
        }

        impl ReasonCode {
            /// Every reason code, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// The stable code string, such as `no_grant`.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $code,)*
                }
            }

            /// The MCP error code the server returns to the client: `denied`
            /// or `limit_exceeded`. The detailed code is for the audit log.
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
    /// The engine has run out of identifiers. Never expected in practice.
    StateExhausted => "state_exhausted", "denied";
    /// A result has more items than allowed. Returned by result checks, never
    /// by `decide`.
    ResultTooManyItems => "result_too_many_items", "limit_exceeded";
    /// A serialized result is larger than allowed. Returned by result checks,
    /// never by `decide`.
    ResultTooLarge => "result_too_large", "limit_exceeded";
}

impl fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn codes_are_unique_snake_case() {
        let mut seen = BTreeSet::new();
        for code in ReasonCode::ALL {
            let text = code.as_str();
            assert!(seen.insert(text), "duplicate {text}");
            assert!(
                text.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{text}"
            );
            assert_eq!(code.to_string(), text);
            assert!(matches!(code.mcp_error_code(), "denied" | "limit_exceeded"));
        }
    }
}
