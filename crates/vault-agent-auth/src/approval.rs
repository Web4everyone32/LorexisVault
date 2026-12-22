use crate::capability::Capability;
use crate::ids::{AgentId, ApprovalId, GrantId, OperationDigest};
use crate::request::Request;
use crate::text::OperationDescription;
use crate::time::Timestamp;

/// Where an approval record stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalState {
    /// Waiting for the user.
    Pending,
    /// Approved by the user; the next identical request consumes it.
    Approved,
    /// Denied by the user; identical requests are denied until it expires.
    Denied,
}

/// A request for the user's approval of one operation.
///
/// It is bound to the identity, the grant, the operation digest, the whole
/// operation (every authorization-relevant fact of the request: capability,
/// stored and resulting entry facts, destination, parameter names, fields,
/// searched fields, result filter), and the description shown to the user. It
/// is valid until `expires`, which is counted from the request and not
/// extended by approving. It is removed when consumed, when any allowed call
/// of the identity has the same digest, when the identity or grant is
/// revoked, and when the kill switch is set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub(crate) id: ApprovalId,
    pub(crate) agent: AgentId,
    pub(crate) grant: GrantId,
    pub(crate) digest: OperationDigest,
    pub(crate) operation: Request,
    pub(crate) description: OperationDescription,
    pub(crate) requested: Timestamp,
    pub(crate) expires: Timestamp,
    pub(crate) state: ApprovalState,
}

impl Approval {
    /// The identifier shown to the user.
    #[must_use]
    pub const fn id(&self) -> ApprovalId {
        self.id
    }

    /// The identity that asked.
    #[must_use]
    pub const fn agent(&self) -> AgentId {
        self.agent
    }

    /// The capability.
    #[must_use]
    pub const fn capability(&self) -> Capability {
        self.operation.capability
    }

    /// The operation it approves, without its approval context.
    #[must_use]
    pub const fn operation(&self) -> &Request {
        &self.operation
    }

    /// The grant the approval belongs to.
    #[must_use]
    pub const fn grant(&self) -> GrantId {
        self.grant
    }

    /// The operation digest.
    #[must_use]
    pub const fn digest(&self) -> OperationDigest {
        self.digest
    }

    /// The secret-free description to show the user.
    #[must_use]
    pub const fn description(&self) -> &OperationDescription {
        &self.description
    }

    /// When it was requested.
    #[must_use]
    pub const fn requested(&self) -> Timestamp {
        self.requested
    }

    /// When it stops being valid.
    #[must_use]
    pub const fn expires(&self) -> Timestamp {
        self.expires
    }

    /// Its state.
    #[must_use]
    pub const fn state(&self) -> ApprovalState {
        self.state
    }

    pub(crate) fn is_live(&self, now: Timestamp) -> bool {
        self.requested <= now && now < self.expires
    }
}
