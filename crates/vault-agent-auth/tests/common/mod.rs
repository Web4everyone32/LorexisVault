//! Shared fixtures. All data is synthetic.
#![allow(dead_code)]

use std::time::Duration;

use vault_agent_auth::{
    AgentId, ApprovalContext, Capability, Category, Constraints, Destination, DisplayName,
    EntryFacts, EntryRef, GrantId, Identity, OperationDescription, OperationDigest, ParameterName,
    Policy, Tag, Timestamp,
};

/// The base time of every test: 2023-11-14T22:13:20Z.
pub const T0: u64 = 1_700_000_000_000;
pub const HOUR: Duration = Duration::from_secs(3600);

pub fn at(offset_millis: u64) -> Timestamp {
    Timestamp::from_unix_millis(T0 + offset_millis)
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

/// A policy with default limits and agents 1 and 2.
pub fn policy() -> Policy {
    let mut policy = Policy::default();
    policy.add_identity(identity(1, None)).unwrap();
    policy.add_identity(identity(2, None)).unwrap();
    policy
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
