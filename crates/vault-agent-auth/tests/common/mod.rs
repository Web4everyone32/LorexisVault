//! Shared fixtures. All data is synthetic.
#![allow(dead_code)]

use std::time::Duration;

use vault_agent_auth::{
    AgentId, ApprovalContext, ApprovalId, CallToken, Capability, Category, Constraints, Decision,
    Destination, DisplayName, EntryFacts, EntryRef, GrantId, Identity, InstanceId, Limits,
    OperationDescription, OperationDigest, ParameterName, Policy, ReasonCode, Request, Tag,
    Timestamp,
};

/// The base time of every test: 2023-11-14T22:13:20Z.
pub const T0: u64 = 1_700_000_000_000;
pub const HOUR: Duration = Duration::from_secs(3600);

pub fn at(offset_millis: u64) -> Timestamp {
    Timestamp::from_unix_millis(T0 + offset_millis)
}

pub fn instance(n: u8) -> InstanceId {
    InstanceId::from_bytes([n; 16]).unwrap()
}

pub fn agent(n: u8) -> AgentId {
    let mut bytes = [0x5a; 16];
    bytes[0] = n;
    AgentId::from_bytes(bytes).unwrap()
}

pub fn identity(n: u8, expires: Option<Timestamp>) -> Identity {
    Identity::new(
        agent(n),
        DisplayName::new(&format!("Synthetic agent {n}")).unwrap(),
        at(0),
        expires,
    )
    .unwrap()
}

/// An empty policy with these limits, the kill switch off, and instance 1.
pub fn empty_with(limits: Limits) -> Policy {
    Policy::new(limits, false, instance(1)).unwrap()
}

/// A policy with these limits and agents 1 and 2.
pub fn policy_with(limits: Limits) -> Policy {
    let mut policy = empty_with(limits);
    policy.add_identity(identity(1, None)).unwrap();
    policy.add_identity(identity(2, None)).unwrap();
    policy
}

/// A policy with default limits and agents 1 and 2.
pub fn policy() -> Policy {
    policy_with(Limits::default())
}

/// Constraints that expire one hour after [`T0`].
pub fn hour() -> Constraints {
    Constraints::new(at(0).saturating_add(HOUR))
}

pub fn grant(policy: &mut Policy, n: u8, capability: Capability, c: Constraints) -> GrantId {
    policy.add_grant(agent(n), capability, c, at(0)).unwrap()
}

pub fn tag(value: &str) -> Tag {
    Tag::new(value).unwrap()
}

pub fn category(value: &str) -> Category {
    Category::new(value).unwrap()
}

pub fn entry_ref(value: &str) -> EntryRef {
    EntryRef::new(value).unwrap()
}

pub fn param(value: &str) -> ParameterName {
    ParameterName::new(value).unwrap()
}

pub fn dest(value: &str) -> Destination {
    Destination::parse(value).unwrap()
}

pub fn existing(reference: &str) -> EntryFacts {
    EntryFacts::existing(entry_ref(reference))
}

pub fn digest(byte: u8) -> OperationDigest {
    OperationDigest::from_bytes([byte; 32])
}

pub fn context(byte: u8) -> ApprovalContext {
    ApprovalContext::new(
        digest(byte),
        OperationDescription::new(&format!("Synthetic operation {byte}")).unwrap(),
    )
}

pub fn req(capability: Capability) -> Request {
    Request::new(capability)
}

/// A comparable summary of a decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Allow(GrantId),
    Deny(ReasonCode),
    Approval(ApprovalId),
}

pub use Outcome::{Allow, Approval, Deny};

/// Decides for agent `n` and keeps any call in progress.
pub fn decide(p: &mut Policy, n: u8, request: &Request, now: Timestamp) -> Decision {
    p.gate(agent(n)).decide(request, now)
}

/// Decides for agent `n`; an allowed call is finished at once.
pub fn check(p: &mut Policy, n: u8, request: &Request, now: Timestamp) -> Outcome {
    let mut gate = p.gate(agent(n));
    match gate.decide(request, now) {
        Decision::Allow { grant, call } => {
            gate.finish_call(call);
            Allow(grant)
        }
        Decision::Deny { reason } => Deny(reason),
        Decision::ApprovalRequired { approval, .. } => Approval(approval),
    }
}

/// Decides for agent `n` and returns the call token, which must be allowed.
pub fn start(p: &mut Policy, n: u8, request: &Request, now: Timestamp) -> CallToken {
    match decide(p, n, request, now) {
        Decision::Allow { call, .. } => call,
        other => panic!("expected allow, got {other:?}"),
    }
}

pub fn finish(p: &mut Policy, n: u8, call: CallToken) {
    p.gate(agent(n)).finish_call(call);
}

/// Decides and expects an approval request.
pub fn pending(p: &mut Policy, n: u8, request: &Request, now: Timestamp) -> ApprovalId {
    match check(p, n, request, now) {
        Approval(id) => id,
        other => panic!("expected approval_required, got {other:?}"),
    }
}
