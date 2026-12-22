//! Durable agent authorization state shared by several processes, as decided
//! in ADR 0010.
//!
//! The state of a [`Policy`] is sealed into one row of an SQLite file. Every
//! operation is one transaction under the file's write lock: load,
//! authenticate, restore, decide or change, and commit. A result is returned
//! only after the commit succeeded.
//!
//! - [`AdminStore`] is for the LorexisVault administrator surface. It creates
//!   the file and changes identities, grants, approvals, and the kill switch.
//! - [`AgentStore`] is for an MCP server process serving one identity. It can
//!   decide, revalidate, and finish calls, and nothing else. The separation is
//!   by type: both hold the same key.
//! - [`request_disable`] turns agents off without a key.
//!
//! **An error is a denial.** When any method here fails, the operation it was
//! asked about must not run or continue. State is never created, repaired, or
//! reset as a side effect.
//!
//! The file proves who wrote it, not that it is the newest version: replacing
//! it with an older valid copy is not detected.
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use vault_agent_auth::{
    AdminError, AgentId, CallToken, Decision, Grant, InstanceId, Limits, Policy, PolicyState,
    ReasonCode, Request, RestoreError, Timestamp,
};
use vault_crypto::{
    CryptoError, SealedContent, SecretKey, fill_random, open_content, seal_content,
};
use vault_format::FormatError;
use vault_format::v1::{self, AgentStateId, EncryptedObject, VaultId};
use vault_storage::{AgentStateFile, AgentStateRow, MAX_AGENT_STATE_BYTES, StorageError};

mod codec;

/// Space kept free for what agents add (approvals, calls, and rate logs) when
/// an administrator adds identities or grants.
const RESERVED_BYTES: usize = 256 * 1024;

/// Supplies the current time. It is called after the file lock is taken.
pub type Clock = Box<dyn Fn() -> Timestamp + Send + Sync>;

/// The system clock. A time before the Unix epoch reads as the epoch, which
/// the policy's high-water mark then overrides.
pub fn system_clock() -> Clock {
    Box::new(|| {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            });
        Timestamp::from_unix_millis(millis)
    })
}

/// An operation on the stored state failed. The operation it was asked about
/// must not run. Carries no stored data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreError {
    /// The file could not be read or written.
    Storage(StorageError),
    /// The file belongs to another vault.
    WrongVault,
    /// The file is not the one that was opened: it was replaced by another.
    Replaced,
    /// The state does not authenticate: the key is wrong, for example after a
    /// vault key rotation, or the file was altered.
    Unauthenticated,
    /// The state was written by a newer version.
    UnsupportedVersion,
    /// The state authenticates but is not a valid encoding.
    InvalidEncoding,
    /// The state authenticates but is inconsistent.
    InvalidState(RestoreError),
    /// The limits are unusable or not whole milliseconds.
    InvalidLimits,
    /// The state would grow past its size limit, or the disk is full. The
    /// operation was not stored. An administrator makes room with
    /// [`Policy::remove_ended_grants`].
    TooLarge,
    /// The policy refused an administrator change.
    Admin(AdminError),
    /// A cryptographic operation failed, such as unavailable randomness.
    Crypto(CryptoError),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(StorageError::NotFound) => f.write_str("agent state file not found"),
            Self::Storage(error) => write!(f, "agent state file: {error}"),
            Self::WrongVault => f.write_str("agent state belongs to another vault"),
            Self::Replaced => f.write_str("agent state file was replaced"),
            Self::Unauthenticated => f.write_str("agent state does not authenticate"),
            Self::UnsupportedVersion => f.write_str("unsupported agent state version"),
            Self::InvalidEncoding => f.write_str("agent state encoding is invalid"),
            Self::InvalidState(error) => write!(f, "agent state is inconsistent: {error}"),
            Self::InvalidLimits => f.write_str("agent limits are invalid"),
            Self::TooLarge => f.write_str("agent state is too large or the disk is full"),
            Self::Admin(error) => write!(f, "{error}"),
            Self::Crypto(error) => write!(f, "cryptographic failure: {error}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<StorageError> for StoreError {
    fn from(error: StorageError) -> Self {
        match error {
            StorageError::TooLarge => Self::TooLarge,
            error => Self::Storage(error),
        }
    }
}

/// Why a call in progress must stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallError {
    /// The policy no longer allows it.
    Denied(ReasonCode),
    /// The state could not be checked.
    Store(StoreError),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // The detailed reason is for the audit log only.
            Self::Denied(reason) => f.write_str(reason.mcp_error_code()),
            Self::Store(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for CallError {}

/// A committed decision.
#[must_use = "a decision must be acted on; an allowed call's token must be finished"]
#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The decision.
    pub decision: Decision,
    /// For an allowed call, the grant as it stood, to filter results with
    /// [`Grant::covers_entry`] and [`Grant::constraints`].
    pub grant: Option<Grant>,
}

/// Records the user's request to turn agents off, without a key.
///
/// The next operation of any [`AgentStore`] or [`AdminStore`] applies it as
/// the policy's kill switch: approvals are voided, calls in progress are
/// interrupted, and everything is denied until an administrator who has the
/// key clears the switch.
///
/// # Errors
///
/// Returns [`StoreError::Storage`] if the file is missing, busy, or not an
/// agent state file. A missing file already denies everything.
pub fn request_disable(path: &Path) -> Result<(), StoreError> {
    Ok(AgentStateFile::at(path).request_disable()?)
}

/// The shared core of both stores.
struct Store {
    file: AgentStateFile,
    vault_id: VaultId,
    state_id: AgentStateId,
    key: SecretKey,
    instance: InstanceId,
    clock: Clock,
    /// Whether to wait longer for the lock, as the user's own operations do.
    patient: bool,
}

fn locked<T>(
    file: &AgentStateFile,
    patient: bool,
    change: impl FnOnce(&AgentStateRow) -> Result<(Option<Vec<u8>>, T), StoreError>,
) -> Result<T, StoreError> {
    if patient {
        file.update_patiently(change)
    } else {
        file.update(change)
    }
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store")
            .field("path", &self.file.path())
            .field("instance", &self.instance)
            .finish_non_exhaustive()
    }
}

/// What a transaction leaves behind.
enum Keep {
    /// Everything the operation did.
    Changes,
    /// Only what happened before it: the clock, expiry, and a disable request.
    Baseline,
}

impl Store {
    fn open(
        path: &Path,
        vault_id: VaultId,
        key: SecretKey,
        clock: Clock,
        patient: bool,
    ) -> Result<(Self, Limits), StoreError> {
        let file = AgentStateFile::at(path);
        let (state_id, limits) = locked(&file, patient, |row| {
            let (limits, state) = open_row(row, &vault_id, &key)?;
            // Report inconsistent state now instead of on the first call.
            Policy::restore(limits, random_instance()?, state).map_err(StoreError::InvalidState)?;
            Ok::<_, StoreError>((None, (row.state_id, limits)))
        })?;
        let store = Self {
            file,
            vault_id,
            state_id,
            key,
            instance: random_instance()?,
            clock,
            patient,
        };
        Ok((store, limits))
    }

    /// Runs `operation` on the current policy in one locked transaction and
    /// returns its value once the result is committed. If the result does not
    /// fit, the baseline is committed instead and the call fails.
    fn transact<T>(
        &self,
        operation: impl FnOnce(&mut Policy, Timestamp) -> (Keep, T),
    ) -> Result<T, StoreError> {
        locked(&self.file, self.patient, |row| {
            if row.state_id != self.state_id {
                return Err(StoreError::Replaced);
            }
            let (limits, stored) = open_row(row, &self.vault_id, &self.key)?;
            let mut policy = Policy::restore(limits, self.instance, stored.clone())
                .map_err(StoreError::InvalidState)?;
            // The lock is held, so no other process can store a later time.
            let now = (self.clock)();
            policy.prune(now);
            if row.disable_requested {
                policy.set_kill_switch(true);
            }
            let baseline = policy.export_state();
            let (keep, value) = operation(&mut policy, now);
            let next = match keep {
                Keep::Changes => policy.export_state(),
                Keep::Baseline => baseline.clone(),
            };
            if next == stored && !row.disable_requested {
                return Ok((None, Ok(value)));
            }
            let seal = |state| seal(&self.key, &self.vault_id, &self.state_id, &limits, state);
            let adds_records = next.next_grant != baseline.next_grant
                || next.identities.len() > baseline.identities.len();
            let limit = if adds_records {
                MAX_AGENT_STATE_BYTES - RESERVED_BYTES
            } else {
                MAX_AGENT_STATE_BYTES
            };
            match seal(&next) {
                Ok(sealed) if sealed.len() <= limit => Ok((Some(sealed), Ok(value))),
                Ok(_) | Err(StoreError::TooLarge) => {
                    Ok((Some(seal(&baseline)?), Err(StoreError::TooLarge)))
                }
                Err(error) => Err(error),
            }
        })?
    }
}

/// The administrator's access to stored agent state. It must never be
/// reachable from an MCP tool.
#[derive(Debug)]
pub struct AdminStore(Store);

impl AdminStore {
    /// Creates the state file with no identities and agents enabled, without
    /// replacing an existing file, and opens it.
    ///
    /// `key` comes from `UnlockedVault::agent_state_key`. The limits are
    /// stored and apply to every process.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidLimits`] for unusable limits or durations
    /// that are not whole milliseconds, and storage and cryptographic errors.
    pub fn create(
        path: &Path,
        vault_id: VaultId,
        key: SecretKey,
        limits: Limits,
        clock: Clock,
    ) -> Result<Self, StoreError> {
        let policy = Policy::new(limits, false, random_instance()?)
            .map_err(|_| StoreError::InvalidLimits)?;
        let state_id = AgentStateId::new(random_bytes()?)
            .map_err(|_| StoreError::Crypto(CryptoError::RandomnessUnavailable))?;
        let sealed_state = seal(&key, &vault_id, &state_id, &limits, &policy.export_state())
            .map_err(|error| match error {
                StoreError::InvalidEncoding => StoreError::InvalidLimits,
                error => error,
            })?;
        AgentStateFile::at(path).create(&AgentStateRow {
            vault_id,
            state_id,
            disable_requested: false,
            sealed_state,
        })?;
        Self::open(path, vault_id, key, clock)
    }

    /// Opens existing state.
    ///
    /// # Errors
    ///
    /// Returns a [`StoreError`] if the file is missing, belongs to another
    /// vault, does not authenticate, or is invalid.
    pub fn open(
        path: &Path,
        vault_id: VaultId,
        key: SecretKey,
        clock: Clock,
    ) -> Result<Self, StoreError> {
        Ok(Self(Store::open(path, vault_id, key, clock, true)?.0))
    }

    /// Runs administrator changes, or only reads, in one transaction. If
    /// `change` returns an error, none of its changes are stored.
    ///
    /// The time passed to `change` was read under the lock.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Admin`] with the error of `change`, or another
    /// [`StoreError`], in which case the change must be assumed not to have
    /// happened and checked again.
    pub fn update<T>(
        &self,
        change: impl FnOnce(&mut Policy, Timestamp) -> Result<T, AdminError>,
    ) -> Result<T, StoreError> {
        self.0
            .transact(|policy, now| {
                let result = change(policy, now);
                let keep = if result.is_ok() {
                    Keep::Changes
                } else {
                    Keep::Baseline
                };
                (keep, result)
            })?
            .map_err(StoreError::Admin)
    }

    /// Seals the state under a new key, after a vault key rotation has been
    /// committed. Processes that hold the old key are denied from then on.
    ///
    /// # Errors
    ///
    /// Returns a [`StoreError`]; this store then keeps using the old key. The
    /// state is normally still sealed under it, but if the commit itself failed
    /// it may already use the new key, so try opening with the new key before
    /// giving the state up.
    pub fn reseal(&mut self, key: SecretKey) -> Result<(), StoreError> {
        let store = &self.0;
        store.file.update_patiently(|row| {
            if row.state_id != store.state_id {
                return Err(StoreError::Replaced);
            }
            let (limits, stored) = open_row(row, &store.vault_id, &store.key)?;
            let mut policy = Policy::restore(limits, store.instance, stored)
                .map_err(StoreError::InvalidState)?;
            if row.disable_requested {
                policy.set_kill_switch(true);
            }
            let sealed = seal(
                &key,
                &store.vault_id,
                &store.state_id,
                &limits,
                &policy.export_state(),
            )?;
            Ok((Some(sealed), ()))
        })?;
        self.0.key = key;
        Ok(())
    }
}

/// One server process's access to stored agent state, for the one identity it
/// authenticated.
#[derive(Debug)]
pub struct AgentStore {
    store: Store,
    agent: AgentId,
    limits: Limits,
}

impl AgentStore {
    /// Opens existing state for `agent`, which the caller has authenticated.
    ///
    /// # Errors
    ///
    /// Returns a [`StoreError`] if the file is missing, belongs to another
    /// vault, does not authenticate, or is invalid.
    pub fn open(
        path: &Path,
        vault_id: VaultId,
        key: SecretKey,
        agent: AgentId,
        clock: Clock,
    ) -> Result<Self, StoreError> {
        let (store, limits) = Store::open(path, vault_id, key, clock, false)?;
        Ok(Self {
            store,
            agent,
            limits,
        })
    }

    /// The identity.
    #[must_use]
    pub const fn agent(&self) -> AgentId {
        self.agent
    }

    /// The stored limits, which never change for a given file. The server
    /// enforces the call timeout and result caps from them.
    #[must_use]
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Decides one request. See
    /// [`AgentGate::decide`](vault_agent_auth::AgentGate::decide).
    ///
    /// # Errors
    ///
    /// Returns a [`StoreError`] if the decision could not be made and stored.
    /// The operation must not run.
    pub fn decide(&self, request: &Request) -> Result<Outcome, StoreError> {
        self.store.transact(|policy, now| {
            let mut gate = policy.gate(self.agent);
            let decision = gate.decide(request, now);
            let grant = decision.grant().and_then(|id| gate.grant(id)).cloned();
            (Keep::Changes, Outcome { decision, grant })
        })
    }

    /// Checks between steps that a call may continue. See
    /// [`AgentGate::revalidate`](vault_agent_auth::AgentGate::revalidate).
    ///
    /// # Errors
    ///
    /// Returns why the call must stop, including any failure to check.
    pub fn revalidate(&self, call: &CallToken) -> Result<(), CallError> {
        self.store
            .transact(|policy, now| {
                let result = policy.gate(self.agent).revalidate(call, now);
                (Keep::Changes, result)
            })
            .map_err(CallError::Store)?
            .map_err(CallError::Denied)
    }

    /// Ends an allowed call and frees its concurrency slot. Call it once per
    /// allowed call, whatever its outcome.
    ///
    /// # Errors
    ///
    /// Returns a [`StoreError`] if this could not be stored. The slot is then
    /// freed when the call's lease ends.
    pub fn finish_call(&self, call: CallToken) -> Result<(), StoreError> {
        self.store.transact(|policy, _| {
            policy.gate(self.agent).finish_call(call);
            (Keep::Changes, ())
        })
    }
}

fn random_bytes() -> Result<[u8; 16], StoreError> {
    let mut bytes = [0; 16];
    fill_random(&mut bytes).map_err(StoreError::Crypto)?;
    Ok(bytes)
}

fn random_instance() -> Result<InstanceId, StoreError> {
    InstanceId::from_bytes(random_bytes()?)
        .map_err(|_| StoreError::Crypto(CryptoError::RandomnessUnavailable))
}

fn context(vault_id: &VaultId, state_id: &AgentStateId) -> Vec<u8> {
    v1::enc_structure(&v1::agent_state_context(vault_id, state_id))
}

fn seal(
    key: &SecretKey,
    vault_id: &VaultId,
    state_id: &AgentStateId,
    limits: &Limits,
    state: &PolicyState,
) -> Result<Vec<u8>, StoreError> {
    let plaintext = codec::encode(limits, state).map_err(|_| StoreError::InvalidEncoding)?;
    let sealed =
        seal_content(key, &context(vault_id, state_id), &plaintext).map_err(StoreError::Crypto)?;
    v1::encode_object(&EncryptedObject {
        iv: sealed.iv,
        ciphertext_and_tag: sealed.ciphertext_and_tag,
        wrapped_content_key: sealed.wrapped_content_key,
    })
    .map_err(|error| match error {
        FormatError::TooLarge => StoreError::TooLarge,
        _ => StoreError::InvalidEncoding,
    })
}

/// Authenticates and decodes a stored row. The storage layer has bounded the
/// object's size.
fn open_row(
    row: &AgentStateRow,
    vault_id: &VaultId,
    key: &SecretKey,
) -> Result<(Limits, PolicyState), StoreError> {
    if row.vault_id != *vault_id {
        return Err(StoreError::WrongVault);
    }
    let object = v1::decode_object(&row.sealed_state).map_err(|_| StoreError::Unauthenticated)?;
    let content = SealedContent {
        iv: object.iv,
        ciphertext_and_tag: object.ciphertext_and_tag,
        wrapped_content_key: object.wrapped_content_key,
    };
    let plaintext = open_content(key, &context(vault_id, &row.state_id), &content).map_err(
        |error| match error {
            CryptoError::AuthenticationFailed => StoreError::Unauthenticated,
            error => StoreError::Crypto(error),
        },
    )?;
    codec::decode(plaintext.expose_secret()).map_err(|error| match error {
        codec::CodecError::UnsupportedVersion => StoreError::UnsupportedVersion,
        codec::CodecError::Malformed => StoreError::InvalidEncoding,
    })
}
