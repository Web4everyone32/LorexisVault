//! Authorization decisions for AI agents, as specified in
//! `docs/security/AGENT_AUTHORIZATION.md`.
//!
//! The engine is a pure library: it performs no I/O, reads no clock, and has
//! no MCP dependency. Callers supply the time, identifiers, and validated
//! parameters, so every decision is reproducible.
//!
//! # Roles
//!
//! - The **LorexisVault administrator surface** (for example `lvault agent …`
//!   or the desktop app) creates and revokes [`Identity`] records and
//!   [`Grant`]s, approves or denies pending [`Approval`]s, and sets the kill
//!   switch. Those [`Policy`] methods must never be reachable from an MCP
//!   tool.
//! - The **MCP server** builds a [`Request`] for each call from its
//!   authenticated identity and server-validated parameters, calls
//!   [`Policy::decide`], runs the operation only on [`Decision::Allow`], and
//!   calls [`Policy::finish_call`] when the operation ends, whatever its
//!   outcome.
//!
//! # Decision procedure
//!
//! [`Policy::decide`] applies the four ordered checks of the specification:
//!
//! 1. the kill switch is off and the identity exists, is not revoked, and is
//!    current;
//! 2. one grant names the capability, is current, has uses left, and its
//!    constraints match every parameter;
//! 3. the identity's concurrency and rate limits are not exceeded;
//! 4. if the grant requires approval, an approved, unexpired, unused approval
//!    exists for the exact operation digest.
//!
//! Everything is evaluated before any state changes. Only then does the engine
//! commit, atomically, the grant use, the rate-limit slot, the concurrency
//! slot, and the approval it consumes. A denial changes no state.
//!
//! # Time
//!
//! Times are [`Timestamp`]s in milliseconds since the Unix epoch, supplied by
//! the caller. A record with an expiry is expired when `now >= expiry`, and a
//! record created after `now` is not yet valid, so a clock that moves
//! backwards denies rather than allows.
//!
//! # Persistence
//!
//! Serialization is not implemented. Every type is plain owned data (no `Rc`,
//! closures, or interior mutability) and all collections are ordered
//! (`BTreeMap`, `BTreeSet`), so a later persistence layer can store the state
//! and iteration is deterministic.
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::arithmetic_side_effects,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented
    )
)]

mod approval;
mod capability;
mod constraints;
mod decision;
mod destination;
mod grant;
mod identity;
mod ids;
mod limits;
mod policy;
mod request;
mod text;
mod time;

pub use approval::{Approval, ApprovalState};
pub use capability::{Capability, EntryField, ParseCapabilityError, ParseEntryFieldError};
pub use constraints::Constraints;
pub use decision::{Decision, ReasonCode};
pub use destination::{Destination, DestinationError, Scheme};
pub use grant::Grant;
pub use identity::{Identity, IdentityError};
pub use ids::{AgentId, AgentIdError, ApprovalId, GrantId, OperationDigest};
pub use limits::{
    DEFAULT_APPROVAL_TTL, DEFAULT_CALL_TIMEOUT, DEFAULT_MAX_CALLS_PER_WINDOW,
    DEFAULT_MAX_CONCURRENT_CALLS, DEFAULT_MAX_GRANT_LIFETIME, DEFAULT_MAX_PENDING_APPROVALS,
    DEFAULT_RATE_WINDOW, LimitError, Limits, MAX_RESULT_BYTES, MAX_RESULT_ITEMS,
    ResultLimitExceeded, check_result_size,
};
pub use policy::{AdminError, Policy};
pub use request::{ApprovalContext, EntryFacts, Request};
pub use text::{
    Category, DisplayName, EntryRef, OperationDescription, ParameterName, Tag, TextError,
};
pub use time::Timestamp;
