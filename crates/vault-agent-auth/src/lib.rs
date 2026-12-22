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
//!   [`Grant`]s, approves or denies pending [`Approval`]s, sets the kill
//!   switch, and recovers the clock. Those [`Policy`] methods must never be
//!   reachable from an MCP tool.
//! - The **MCP server** borrows an [`AgentGate`] for the identity it
//!   authenticated, builds a [`Request`] for each call from server-validated
//!   parameters, calls [`AgentGate::decide`], runs the operation only on
//!   [`Decision::Allow`], checks [`AgentGate::revalidate`] between steps, and
//!   passes the [`CallToken`] to [`AgentGate::finish_call`] when the
//!   operation ends, whatever its outcome. Agents see only
//!   [`ReasonCode::mcp_error_code`]; detailed reason codes are for the audit
//!   log.
//!
//! # Decision procedure
//!
//! [`AgentGate::decide`] checks, in order: the identity is known and current;
//! the kill switch is off; the concurrency and rate limits are not exceeded;
//! one grant covers the request; and, if that grant requires approval, an
//! approval exists for the exact operation and digest. The specification
//! lists the limits after the grant; this engine checks them first, and every
//! request that passes them takes a rate slot whatever the outcome, so an
//! agent cannot probe its grants without limit and limit errors reveal
//! nothing about grants.
//!
//! Everything is evaluated before any state changes. Only then does the engine
//! commit, atomically, the rate-limit slot, the grant use, the concurrency
//! slot, and the approvals it consumes.
//!
//! # Time
//!
//! Times are [`Timestamp`]s in milliseconds since the Unix epoch, supplied by
//! the caller. The policy keeps a high-water mark and uses the later of it and
//! the supplied time, so a clock that moves backwards never revives anything.
//! A record with an expiry is expired when `now >= expiry`. See [`Policy`] for
//! recovery from a clock that ran ahead.
//!
//! # Persistence
//!
//! This crate does not serialize or store anything. [`Policy::export_state`] and
//! [`Policy::restore`] convert to and from [`PolicyState`], plain owned data
//! that a persistence layer such as `vault-agent-store` can store. All collections are ordered
//! (`BTreeMap`, `BTreeSet`), so iteration is deterministic.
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
mod state;
mod text;
mod time;

pub use approval::{Approval, ApprovalState};
pub use capability::{Capability, EntryField, ParseCapabilityError, ParseEntryFieldError};
pub use constraints::Constraints;
pub use decision::{CallToken, Decision, ReasonCode};
pub use destination::{Destination, DestinationError, Scheme};
pub use grant::{Grant, MAX_REQUEST_SET_MEMBERS, MAX_SELECTOR_MEMBERS};
pub use identity::{Identity, IdentityError};
pub use ids::{
    AgentId, AgentIdError, ApprovalId, GrantId, InstanceId, InstanceIdError, OperationDigest,
    ParseApprovalIdError,
};
pub use limits::{
    DEFAULT_APPROVAL_TTL, DEFAULT_CALL_TIMEOUT, DEFAULT_MAX_CALLS_PER_WINDOW,
    DEFAULT_MAX_CONCURRENT_CALLS, DEFAULT_MAX_GRANT_LIFETIME, DEFAULT_MAX_PENDING_APPROVALS,
    DEFAULT_RATE_WINDOW, LimitError, Limits, MAX_RESULT_BYTES, MAX_RESULT_ITEMS,
    ResultLimitExceeded, check_result_size,
};
pub use policy::{AdminError, AgentGate, Policy};
pub use request::{ApprovalContext, EntryFacts, Request};
pub use state::{
    ApprovalRecord, CallRecord, GrantRecord, IdentityRecord, PolicyState, RestoreError,
};
pub use text::{
    Category, DisplayName, EntryRef, OperationDescription, ParameterName, Tag, TextError,
};
pub use time::Timestamp;
