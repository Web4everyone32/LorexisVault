//! Shared fixtures. All data is synthetic.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use vault_agent_auth::{
    AgentId, ApprovalContext, Capability, Constraints, DisplayName, EntryFacts, EntryRef, GrantId,
    Identity, Limits, OperationDescription, OperationDigest, Request, Timestamp,
};
use vault_agent_store::{AdminStore, AgentStore, Clock};
use vault_crypto::SecretKey;
use vault_format::v1::VaultId;

/// The base time of every test.
pub const T0: u64 = 1_700_000_000_000;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A unique directory that is removed on drop.
pub struct TestDir(PathBuf);

impl TestDir {
    pub fn new(name: &str) -> Self {
        let count = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "vault-agent-store-{name}-{}-{count}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn state(&self) -> PathBuf {
        self.0.join("agents.lvagent")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn at(offset: u64) -> Timestamp {
    Timestamp::from_unix_millis(T0 + offset)
}

/// A clock that stands at one time.
pub fn fixed(offset: u64) -> Clock {
    Box::new(move || at(offset))
}

/// A clock the test moves.
#[derive(Clone)]
pub struct Hand(Arc<AtomicU64>);

impl Hand {
    pub fn new(offset: u64) -> Self {
        Self(Arc::new(AtomicU64::new(offset)))
    }

    pub fn set(&self, offset: u64) {
        self.0.store(offset, Ordering::SeqCst);
    }

    pub fn clock(&self) -> Clock {
        let hand = Arc::clone(&self.0);
        Box::new(move || at(hand.load(Ordering::SeqCst)))
    }
}

pub fn key() -> SecretKey {
    SecretKey::from_bytes([0x42; 32])
}

pub fn vault() -> VaultId {
    VaultId::new([0x11; 16]).unwrap()
}

pub fn agent() -> AgentId {
    AgentId::from_bytes([0x5a; 16]).unwrap()
}

/// New state with one identity.
pub fn admin(path: &Path, limits: Limits, clock: Clock) -> AdminStore {
    let admin = AdminStore::create(path, vault(), key(), limits, clock).unwrap();
    admin
        .update(|policy, now| {
            policy.add_identity(
                Identity::new(
                    agent(),
                    DisplayName::new("Synthetic agent").unwrap(),
                    now,
                    None,
                )
                .unwrap(),
            )
        })
        .unwrap();
    admin
}

pub fn server(path: &Path, clock: Clock) -> AgentStore {
    AgentStore::open(path, vault(), key(), agent(), clock).unwrap()
}

pub fn hour() -> Constraints {
    Constraints::new(at(0).saturating_add(Duration::from_secs(3600)))
}

pub fn grant(admin: &AdminStore, capability: Capability, constraints: Constraints) -> GrantId {
    admin
        .update(|policy, now| policy.add_grant(agent(), capability, constraints, now))
        .unwrap()
}

pub fn status() -> Request {
    Request::new(Capability::VaultStatus)
}

pub fn digest() -> OperationDigest {
    OperationDigest::from_bytes([3; 32])
}

pub const DESCRIPTION: &str = "SYNTHETIC-DESCRIPTION trash rec1";

pub fn trash() -> Request {
    Request::new(Capability::EntriesTrash)
        .with_entry(EntryFacts::existing(EntryRef::new("rec1").unwrap()))
        .with_approval_context(ApprovalContext::new(
            digest(),
            OperationDescription::new(DESCRIPTION).unwrap(),
        ))
}
