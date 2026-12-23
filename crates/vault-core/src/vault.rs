//! Authenticated v1 vault state and key lifecycle transitions.
//!
//! Every operation reads a [`VaultSnapshot`] and, on success, returns a new
//! staged snapshot. Inputs are never modified, so a failed operation leaves
//! the prior snapshot usable. Durable atomic commit of a staged snapshot is the
//! storage layer's responsibility.

use std::collections::BTreeSet;
use std::fmt;
use std::num::NonZeroU64;

use vault_crypto::{
    Argon2idParams, CryptoError, KeyWrapAlgorithm, Plaintext, SealedContent, SecretKey,
    derive_passphrase_key, derive_subkey, fill_random, open_content, seal_content, sha256,
    unwrap_key, wrap_key,
};
use vault_format::FormatError;
use vault_format::v1::{
    self, EncryptedObject, ManifestEntry, PassphraseSlot, RecordId, RecordRow, VaultHeader,
    VaultId, VaultSnapshot,
};
use zeroize::Zeroizing;

use crate::{KeyGeneration, KeyGenerationError};

const MAX_PASSPHRASE_BYTES: usize = 1024;
const ID_ATTEMPTS: usize = 8;
/// HKDF context prefix of the agent state key. The zero byte ends the label;
/// the vault identifier and generation that follow have fixed lengths.
const AGENT_STATE_KEY_LABEL: &[u8] = b"LorexisVault agent state key v1\0";

/// Argon2id work factors for creating a new passphrase slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KdfProfile {
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}

impl KdfProfile {
    /// The v1 creation profile: 256 MiB, three passes, and four lanes, at the
    /// documented memory-times-passes ceiling. Hardware calibration within the
    /// v1 bounds is still open.
    pub const V1_DEFAULT: Self = Self {
        memory_kib: 262_144,
        passes: 3,
        lanes: 4,
    };

    /// The smallest accepted v1 profile, for synthetic tests.
    pub const V1_MINIMUM: Self = Self {
        memory_kib: 65_536,
        passes: 1,
        lanes: 1,
    };
}

/// A vault operation failed. Secret inputs are never included.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum VaultError {
    /// The passphrase is not 1 to 1024 bytes of UTF-8.
    InvalidPassphrase,
    /// Wrong credentials or unauthenticated slot or manifest data.
    UnlockFailed,
    /// The stored rows are structurally invalid or unsupported.
    Format(FormatError),
    /// Authenticated data disagrees with the visible rows or a record failed
    /// authentication under its own context.
    IntegrityFailure,
    /// The snapshot is not the one this unlocked state authenticated.
    Conflict,
    /// The requested record is not in the manifest.
    RecordNotFound,
    /// The vault already holds the maximum number of records.
    TooManyRecords,
    /// The key generation cannot advance further.
    GenerationExhausted,
    /// A cryptographic operation failed for a reason other than
    /// authentication, such as unavailable randomness.
    Crypto(CryptoError),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPassphrase => f.write_str("passphrase must be 1 to 1024 bytes of UTF-8"),
            Self::UnlockFailed => f.write_str("could not unlock the vault"),
            Self::Format(error) => write!(f, "vault format error: {error}"),
            Self::IntegrityFailure => f.write_str("vault integrity check failed"),
            Self::Conflict => f.write_str("vault changed since it was unlocked"),
            Self::RecordNotFound => f.write_str("record not found"),
            Self::TooManyRecords => f.write_str("vault record limit reached"),
            Self::GenerationExhausted => f.write_str("key generation cannot advance"),
            Self::Crypto(error) => write!(f, "cryptographic failure: {error}"),
        }
    }
}

impl std::error::Error for VaultError {}

impl From<FormatError> for VaultError {
    fn from(error: FormatError) -> Self {
        Self::Format(error)
    }
}

impl From<CryptoError> for VaultError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<KeyGenerationError> for VaultError {
    fn from(_: KeyGenerationError) -> Self {
        Self::GenerationExhausted
    }
}

/// Decrypted record contents. The owned buffer is wiped on drop.
pub struct RecordContents {
    plaintext: Plaintext,
    start: usize,
}

impl RecordContents {
    /// Borrow the record contents for an authorized operation.
    pub fn expose_secret(&self) -> &[u8] {
        &self.plaintext.expose_secret()[self.start..]
    }
}

impl fmt::Debug for RecordContents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecordContents([redacted])")
    }
}

/// A new snapshot ready for one atomic commit, with the unlocked state that
/// matches it. Dropping it discards the candidate and wipes its key.
#[derive(Debug)]
pub struct Staged {
    pub snapshot: VaultSnapshot,
    pub session: UnlockedVault,
}

/// An authenticated, unlocked vault. Holds the vault key until dropped or
/// locked. Every operation first checks that the given snapshot is the one
/// this state authenticated.
pub struct UnlockedVault {
    vault_id: VaultId,
    generation: KeyGeneration,
    key: SecretKey,
    slot: PassphraseSlot,
    sealed_manifest: Vec<u8>,
    entries: Vec<ManifestEntry>,
}

impl fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedVault")
            .field("vault_id", &self.vault_id)
            .field("generation", &self.generation)
            .field("records", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl UnlockedVault {
    /// Create an empty vault with a fresh identifier, vault key, and salt.
    ///
    /// # Errors
    ///
    /// Fails on an invalid passphrase or profile, or unavailable randomness.
    pub fn create(passphrase: &[u8], profile: KdfProfile) -> Result<Staged, VaultError> {
        check_passphrase(passphrase)?;
        v1::validate_argon2id(profile.memory_kib, profile.passes, profile.lanes)?;
        let vault_id = random_id(VaultId::new)?;
        let key = SecretKey::generate()?;
        let slot = new_slot(passphrase, profile, &key)?;
        let session = Self::seal(vault_id, KeyGeneration::INITIAL, key, slot, Vec::new())?;
        Ok(session.stage(Vec::new()))
    }

    /// Authenticate a snapshot with its passphrase.
    ///
    /// Structure and parameter bounds are checked before key derivation.
    /// Unlocking requires a successful slot unwrap, manifest authentication,
    /// and an exact match between the manifest and the visible record rows.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Format`] for out-of-bounds or malformed public
    /// data before derivation, [`VaultError::UnlockFailed`] alike for a wrong
    /// passphrase and in-bounds alterations of slot or manifest data, and
    /// [`VaultError::IntegrityFailure`]
    /// when the authenticated manifest disagrees with the record rows.
    pub fn unlock(snapshot: &VaultSnapshot, passphrase: &[u8]) -> Result<Self, VaultError> {
        check_passphrase(passphrase)?;
        snapshot.validate_structure()?;
        let manifest = v1::decode_object(&snapshot.header.sealed_manifest)?;
        let generation = KeyGeneration::try_from(snapshot.header.active_generation.get())?;
        let key = unwrap_slot(&snapshot.slot, passphrase)?;
        Self::authenticate(snapshot, manifest, generation, key)
    }

    /// Authenticate a changed snapshot of the same vault with the key this
    /// state already holds, without the passphrase.
    ///
    /// This is for a client whose vault file was changed by another program.
    /// Success proves that a holder of the vault key wrote exactly these
    /// rows. It does not prove that they are the newest rows: an older
    /// snapshot of the same key generation and passphrase slot is accepted,
    /// as it is by [`Self::unlock`].
    ///
    /// The manifest is bound to the passphrase slot, so an altered slot never
    /// authenticates. A slot that was replaced by a real passphrase change
    /// would, because the vault key stays the same. It is refused anyway: a
    /// session does not outlive the passphrase it was opened with.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Conflict`] for another vault, key generation, or
    /// passphrase slot. Otherwise returns the errors of [`Self::unlock`] for
    /// the same faults: [`VaultError::Format`] for malformed rows,
    /// [`VaultError::UnlockFailed`] for a manifest that does not
    /// authenticate, and [`VaultError::IntegrityFailure`] when the manifest
    /// disagrees with the record rows.
    pub fn reopen(&self, snapshot: &VaultSnapshot) -> Result<Self, VaultError> {
        snapshot.validate_structure()?;
        if snapshot.header.vault_id != self.vault_id
            || snapshot.header.active_generation.get() != self.generation.get()
            || snapshot.slot != self.slot
        {
            return Err(VaultError::Conflict);
        }
        let manifest = v1::decode_object(&snapshot.header.sealed_manifest)?;
        Self::authenticate(snapshot, manifest, self.generation, self.key.duplicate())
    }

    /// Authenticate the manifest of a structurally valid snapshot under `key`
    /// and require the visible rows to match it.
    fn authenticate(
        snapshot: &VaultSnapshot,
        manifest: EncryptedObject,
        generation: KeyGeneration,
        key: SecretKey,
    ) -> Result<Self, VaultError> {
        let context = v1::manifest_context(
            &snapshot.header.vault_id,
            snapshot.header.active_generation,
            &snapshot.slot,
        );
        let plaintext = open_decoded(&key, &context, manifest).map_err(|error| match error {
            VaultError::Crypto(CryptoError::AuthenticationFailed) => VaultError::UnlockFailed,
            other => other,
        })?;
        // The manifest is authenticated, so a decoding failure here means the
        // writer produced invalid data under the vault key.
        let entries = v1::decode_manifest(plaintext.expose_secret())
            .map_err(|_| VaultError::IntegrityFailure)?;
        check_rows(
            &entries,
            snapshot.header.active_generation,
            &snapshot.records,
        )?;
        Ok(Self {
            vault_id: snapshot.header.vault_id,
            generation,
            key,
            slot: snapshot.slot.clone(),
            sealed_manifest: snapshot.header.sealed_manifest.clone(),
            entries,
        })
    }

    /// The authenticated vault identifier.
    pub fn vault_id(&self) -> &VaultId {
        &self.vault_id
    }

    /// The authenticated active key generation.
    pub fn generation(&self) -> KeyGeneration {
        self.generation
    }

    /// Authenticated record identifiers in manifest order.
    pub fn record_ids(&self) -> impl Iterator<Item = &RecordId> {
        self.entries.iter().map(|entry| &entry.record_id)
    }

    /// Derive the key that seals this vault's agent authorization state.
    ///
    /// It is an HKDF-SHA-256 subkey of the vault key, bound to its purpose,
    /// the vault identifier, and the key generation. It opens nothing in the
    /// vault and changes when the vault key is rotated.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Crypto`] if derivation fails.
    pub fn agent_state_key(&self) -> Result<SecretKey, VaultError> {
        let stored = snapshot_generation(self.generation)?;
        let mut context = AGENT_STATE_KEY_LABEL.to_vec();
        context.extend_from_slice(self.vault_id.as_bytes());
        context.extend_from_slice(&v1::encode_generation(stored));
        Ok(derive_subkey(&self.key, None, &context)?)
    }

    /// End the unlocked session and wipe the vault key.
    pub fn lock(self) {}

    /// Authenticate and decrypt one record.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::RecordNotFound`] for an unknown identifier and
    /// [`VaultError::IntegrityFailure`] if the stored object does not match
    /// its manifest digest or fails authentication in its own context.
    pub fn read_record(
        &self,
        snapshot: &VaultSnapshot,
        record_id: &RecordId,
    ) -> Result<RecordContents, VaultError> {
        self.ensure_current(snapshot)?;
        let row = snapshot
            .records
            .iter()
            .find(|row| &row.record_id == record_id)
            .ok_or(VaultError::RecordNotFound)?;
        self.open_record(row)
    }

    /// Authenticate and decrypt every record, in snapshot order.
    ///
    /// The snapshot is checked once, so this is much faster than calling
    /// [`Self::read_record`] for each identifier, which checks all rows every
    /// time.
    ///
    /// # Errors
    ///
    /// Returns the first failure of [`Self::read_record`], and no contents.
    pub fn read_all(
        &self,
        snapshot: &VaultSnapshot,
    ) -> Result<Vec<(RecordId, RecordContents)>, VaultError> {
        self.ensure_current(snapshot)?;
        snapshot
            .records
            .iter()
            .map(|row| Ok((row.record_id, self.open_record(row)?)))
            .collect()
    }

    /// Authenticate every record in the snapshot.
    ///
    /// # Errors
    ///
    /// Returns the first failure of [`Self::read_record`].
    pub fn verify_all(&self, snapshot: &VaultSnapshot) -> Result<(), VaultError> {
        self.ensure_current(snapshot)?;
        snapshot
            .records
            .iter()
            .try_for_each(|row| self.open_record(row).map(drop))
    }

    /// Stage a snapshot that adds a record with a fresh random identifier.
    ///
    /// # Errors
    ///
    /// Fails on a snapshot conflict, the record limit, or a format or
    /// cryptographic failure.
    pub fn insert_record(
        &self,
        snapshot: &VaultSnapshot,
        contents: &[u8],
    ) -> Result<(RecordId, Staged), VaultError> {
        self.ensure_current(snapshot)?;
        let record_id = random_id(|bytes| {
            let id = RecordId::new(bytes)?;
            if self.entries.iter().any(|entry| entry.record_id == id) {
                return Err(FormatError::InvalidParameters);
            }
            Ok(id)
        })?;
        Ok((
            record_id,
            self.stage_record(snapshot, &record_id, contents)?,
        ))
    }

    /// Stage a snapshot that replaces one existing record. The replacement is
    /// sealed with a fresh content key, and the manifest is resealed. New
    /// records get random identifiers through [`Self::insert_record`].
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::RecordNotFound`] for an unknown identifier, and
    /// fails on a snapshot conflict or a format or cryptographic failure.
    pub fn put_record(
        &self,
        snapshot: &VaultSnapshot,
        record_id: &RecordId,
        contents: &[u8],
    ) -> Result<Staged, VaultError> {
        self.ensure_current(snapshot)?;
        if !self
            .entries
            .iter()
            .any(|entry| &entry.record_id == record_id)
        {
            return Err(VaultError::RecordNotFound);
        }
        self.stage_record(snapshot, record_id, contents)
    }

    fn stage_record(
        &self,
        snapshot: &VaultSnapshot,
        record_id: &RecordId,
        contents: &[u8],
    ) -> Result<Staged, VaultError> {
        let mut records: Vec<RecordRow> = snapshot
            .records
            .iter()
            .filter(|row| &row.record_id != record_id)
            .cloned()
            .collect();
        if records.len() >= v1::MAX_RECORDS {
            return Err(VaultError::TooManyRecords);
        }
        records.push(seal_record(
            &self.key,
            &self.vault_id,
            self.generation,
            record_id,
            contents,
        )?);
        self.restage(records)
    }

    /// Stage a snapshot without one record.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::RecordNotFound`] if the record is absent.
    pub fn remove_record(
        &self,
        snapshot: &VaultSnapshot,
        record_id: &RecordId,
    ) -> Result<Staged, VaultError> {
        self.ensure_current(snapshot)?;
        if !self
            .entries
            .iter()
            .any(|entry| &entry.record_id == record_id)
        {
            return Err(VaultError::RecordNotFound);
        }
        let records = snapshot
            .records
            .iter()
            .filter(|row| &row.record_id != record_id)
            .cloned()
            .collect();
        self.restage(records)
    }

    /// Stage a passphrase change after re-authenticating the current
    /// passphrase. Wraps the unchanged vault key under a fresh salt and the new
    /// passphrase, then reseals the manifest for the new slot context. Records
    /// and the generation are unchanged. Commit the slot and manifest together.
    ///
    /// Confirming the new passphrase is the client's responsibility.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::UnlockFailed`] if the current passphrase does not
    /// open the slot.
    pub fn change_passphrase(
        &self,
        snapshot: &VaultSnapshot,
        current: &[u8],
        new: &[u8],
        profile: KdfProfile,
    ) -> Result<Staged, VaultError> {
        self.ensure_current(snapshot)?;
        check_passphrase(new)?;
        v1::validate_argon2id(profile.memory_kib, profile.passes, profile.lanes)?;
        self.reauthenticate(current)?;
        let slot = new_slot(new, profile, &self.key)?;
        let session = Self::seal(
            self.vault_id,
            self.generation,
            self.key.duplicate(),
            slot,
            self.entries.clone(),
        )?;
        Ok(session.stage(snapshot.records.clone()))
    }

    /// Stage a vault key rotation after re-authenticating the passphrase.
    ///
    /// Generates a fresh vault key at the successor generation, authenticates
    /// and re-encrypts every record in the new context, rewraps the key under
    /// the existing passphrase key and salt, and reseals the manifest.
    ///
    /// # Errors
    ///
    /// Fails on a conflict, wrong passphrase, exhausted generation, or any
    /// record that fails authentication.
    pub fn rotate(
        &self,
        snapshot: &VaultSnapshot,
        passphrase: &[u8],
    ) -> Result<Staged, VaultError> {
        self.ensure_current(snapshot)?;
        let generation = self.generation.successor()?;
        let stored = NonZeroU64::new(generation.get()).ok_or(VaultError::GenerationExhausted)?;
        let slot_key = self.reauthenticate(passphrase)?;
        let key = SecretKey::generate()?;
        let mut records = Vec::new();
        records
            .try_reserve_exact(snapshot.records.len())
            .map_err(|_| VaultError::Crypto(CryptoError::AllocationFailed))?;
        for row in &snapshot.records {
            let contents = self.open_record(row)?;
            records.push(seal_record(
                &key,
                &self.vault_id,
                generation,
                &row.record_id,
                contents.expose_secret(),
            )?);
        }
        let slot = PassphraseSlot {
            wrapped_key: wrap_key(KeyWrapAlgorithm::Aes256Kwp, &slot_key, &key)?,
            ..self.slot.clone()
        };
        drop(slot_key);
        let entries = manifest_entries(&records, stored)?;
        let session = Self::seal(self.vault_id, generation, key, slot, entries)?;
        Ok(session.stage(records))
    }

    /// Stage a separate vault holding the same records under a fresh vault
    /// identifier, vault key, initial generation, and slot salt. Restore uses
    /// this so a restored, possibly old snapshot never continues the source
    /// vault's identity or key state.
    ///
    /// Every record also receives a fresh random identifier that differs from
    /// every source identifier, so the two files share no record identifier.
    /// Row `i` of the staged snapshot holds the contents of source row `i`;
    /// record identifiers carry no other meaning, and callers that name
    /// records across a re-key must look them up again by their contents.
    /// Storage orders rows by identifier, so the stored order is a fresh
    /// random permutation. The record count and envelope lengths still
    /// correspond.
    ///
    /// # Errors
    ///
    /// Fails on a conflict, a wrong passphrase, an invalid profile, or any
    /// record that fails authentication.
    pub fn rekey_into_new_vault(
        &self,
        snapshot: &VaultSnapshot,
        passphrase: &[u8],
        profile: KdfProfile,
    ) -> Result<Staged, VaultError> {
        self.ensure_current(snapshot)?;
        v1::validate_argon2id(profile.memory_kib, profile.passes, profile.lanes)?;
        drop(self.reauthenticate(passphrase)?);
        let vault_id = random_id(|bytes| {
            let id = VaultId::new(bytes)?;
            if id == self.vault_id {
                return Err(FormatError::InvalidParameters);
            }
            Ok(id)
        })?;
        let generation = KeyGeneration::INITIAL;
        let key = SecretKey::generate()?;
        let mut records = Vec::new();
        records
            .try_reserve_exact(snapshot.records.len())
            .map_err(|_| VaultError::Crypto(CryptoError::AllocationFailed))?;
        // Every identifier in either vault, so a new one is never reused.
        let mut taken: BTreeSet<RecordId> =
            snapshot.records.iter().map(|row| row.record_id).collect();
        for row in &snapshot.records {
            let contents = self.open_record(row)?;
            let record_id = random_id(|bytes| {
                let id = RecordId::new(bytes)?;
                if taken.contains(&id) {
                    return Err(FormatError::InvalidParameters);
                }
                Ok(id)
            })?;
            taken.insert(record_id);
            records.push(seal_record(
                &key,
                &vault_id,
                generation,
                &record_id,
                contents.expose_secret(),
            )?);
        }
        let slot = new_slot(passphrase, profile, &key)?;
        let entries = manifest_entries(&records, snapshot_generation(generation)?)?;
        let session = Self::seal(vault_id, generation, key, slot, entries)?;
        Ok(session.stage(records))
    }

    fn reauthenticate(&self, passphrase: &[u8]) -> Result<SecretKey, VaultError> {
        check_passphrase(passphrase)?;
        let params = argon2_params(&self.slot)?;
        let slot_key = derive_passphrase_key(passphrase, &self.slot.salt, &params)?;
        // The slot was authenticated through the manifest context at unlock, so
        // a successful unwrap proves the passphrase.
        unwrap_key(
            KeyWrapAlgorithm::Aes256Kwp,
            &slot_key,
            &self.slot.wrapped_key,
        )
        .map_err(|_| VaultError::UnlockFailed)?;
        Ok(slot_key)
    }

    fn ensure_current(&self, snapshot: &VaultSnapshot) -> Result<(), VaultError> {
        let header = &snapshot.header;
        if header.vault_id != self.vault_id
            || header.active_generation.get() != self.generation.get()
            || header.sealed_manifest != self.sealed_manifest
            || snapshot.slot != self.slot
        {
            return Err(VaultError::Conflict);
        }
        check_rows(&self.entries, header.active_generation, &snapshot.records)
            .map_err(|_| VaultError::Conflict)
    }

    fn open_record(&self, row: &RecordRow) -> Result<RecordContents, VaultError> {
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.record_id == row.record_id)
            .ok_or(VaultError::IntegrityFailure)?;
        if entry.generation != row.generation || entry.digest != sha256(&row.envelope) {
            return Err(VaultError::IntegrityFailure);
        }
        let object = v1::decode_object(&row.envelope).map_err(|_| VaultError::IntegrityFailure)?;
        let context = v1::record_context(&self.vault_id, row.generation, &row.record_id);
        let plaintext =
            open_decoded(&self.key, &context, object).map_err(|_| VaultError::IntegrityFailure)?;
        let contents = v1::decode_record_plaintext(plaintext.expose_secret())
            .map_err(|_| VaultError::IntegrityFailure)?;
        let start = plaintext.expose_secret().len() - contents.len();
        Ok(RecordContents { plaintext, start })
    }

    fn restage(&self, records: Vec<RecordRow>) -> Result<Staged, VaultError> {
        let stored = snapshot_generation(self.generation)?;
        let entries = manifest_entries(&records, stored)?;
        let session = Self::seal(
            self.vault_id,
            self.generation,
            self.key.duplicate(),
            self.slot.clone(),
            entries,
        )?;
        Ok(session.stage(records))
    }

    fn seal(
        vault_id: VaultId,
        generation: KeyGeneration,
        key: SecretKey,
        slot: PassphraseSlot,
        entries: Vec<ManifestEntry>,
    ) -> Result<Self, VaultError> {
        let stored = snapshot_generation(generation)?;
        let plaintext = v1::encode_manifest(&entries)?;
        let context = v1::manifest_context(&vault_id, stored, &slot);
        let sealed_manifest = seal_object(&key, &context, &plaintext)?;
        Ok(Self {
            vault_id,
            generation,
            key,
            slot,
            sealed_manifest,
            entries,
        })
    }

    fn stage(self, records: Vec<RecordRow>) -> Staged {
        let snapshot = VaultSnapshot {
            header: VaultHeader {
                vault_id: self.vault_id,
                active_generation: NonZeroU64::new(self.generation.get())
                    .expect("key generations are nonzero"),
                sealed_manifest: self.sealed_manifest.clone(),
            },
            slot: self.slot.clone(),
            records,
        };
        Staged {
            snapshot,
            session: self,
        }
    }
}

fn check_passphrase(passphrase: &[u8]) -> Result<(), VaultError> {
    if passphrase.is_empty()
        || passphrase.len() > MAX_PASSPHRASE_BYTES
        || std::str::from_utf8(passphrase).is_err()
    {
        return Err(VaultError::InvalidPassphrase);
    }
    Ok(())
}

fn argon2_params(slot: &PassphraseSlot) -> Result<Argon2idParams, VaultError> {
    slot.validate()?;
    Ok(Argon2idParams::new(
        slot.memory_kib,
        slot.passes,
        slot.lanes,
    )?)
}

fn new_slot(
    passphrase: &[u8],
    profile: KdfProfile,
    key: &SecretKey,
) -> Result<PassphraseSlot, VaultError> {
    let mut salt = [0; 16];
    fill_random(&mut salt)?;
    let mut slot = PassphraseSlot {
        salt,
        memory_kib: profile.memory_kib,
        passes: profile.passes,
        lanes: profile.lanes,
        wrapped_key: [0; 40],
    };
    let slot_key = derive_passphrase_key(passphrase, &slot.salt, &argon2_params(&slot)?)?;
    slot.wrapped_key = wrap_key(KeyWrapAlgorithm::Aes256Kwp, &slot_key, key)?;
    Ok(slot)
}

fn unwrap_slot(slot: &PassphraseSlot, passphrase: &[u8]) -> Result<SecretKey, VaultError> {
    let params = argon2_params(slot)?;
    let slot_key = derive_passphrase_key(passphrase, &slot.salt, &params)?;
    unwrap_key(KeyWrapAlgorithm::Aes256Kwp, &slot_key, &slot.wrapped_key)
        .map_err(|_| VaultError::UnlockFailed)
}

fn snapshot_generation(generation: KeyGeneration) -> Result<NonZeroU64, VaultError> {
    NonZeroU64::new(generation.get()).ok_or(VaultError::GenerationExhausted)
}

fn random_id<T>(make: impl Fn([u8; 16]) -> Result<T, FormatError>) -> Result<T, VaultError> {
    for _ in 0..ID_ATTEMPTS {
        let mut bytes = [0; 16];
        fill_random(&mut bytes)?;
        if let Ok(id) = make(bytes) {
            return Ok(id);
        }
    }
    Err(VaultError::Crypto(CryptoError::RandomnessUnavailable))
}

fn seal_record(
    key: &SecretKey,
    vault_id: &VaultId,
    generation: KeyGeneration,
    record_id: &RecordId,
    contents: &[u8],
) -> Result<RecordRow, VaultError> {
    let stored = snapshot_generation(generation)?;
    let mut plaintext = Zeroizing::new(Vec::new());
    v1::encode_record_plaintext(contents, &mut plaintext)?;
    let context = v1::record_context(vault_id, stored, record_id);
    Ok(RecordRow {
        record_id: *record_id,
        generation: stored,
        envelope: seal_object(key, &context, &plaintext)?,
    })
}

fn manifest_entries(
    records: &[RecordRow],
    generation: NonZeroU64,
) -> Result<Vec<ManifestEntry>, VaultError> {
    let mut entries: Vec<ManifestEntry> = records
        .iter()
        .map(|row| ManifestEntry {
            record_id: row.record_id,
            generation,
            digest: sha256(&row.envelope),
        })
        .collect();
    entries.sort_unstable_by_key(|a| a.record_id);
    Ok(entries)
}

/// Require the visible rows to equal the authenticated manifest exactly.
fn check_rows(
    entries: &[ManifestEntry],
    generation: NonZeroU64,
    records: &[RecordRow],
) -> Result<(), VaultError> {
    if entries.len() != records.len() {
        return Err(VaultError::IntegrityFailure);
    }
    let mut rows: Vec<&RecordRow> = records.iter().collect();
    rows.sort_unstable_by_key(|a| a.record_id);
    let matches = entries.iter().zip(rows).all(|(entry, row)| {
        entry.generation == generation
            && entry.record_id == row.record_id
            && entry.generation == row.generation
            && entry.digest == sha256(&row.envelope)
    });
    if !matches {
        return Err(VaultError::IntegrityFailure);
    }
    Ok(())
}

/// Seal one object with a fresh content key and IV, then encode it.
#[doc(hidden)]
pub fn seal_object(
    key: &SecretKey,
    external_aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let aad = v1::enc_structure(external_aad);
    let sealed = seal_content(key, &aad, plaintext)?;
    Ok(v1::encode_object(&EncryptedObject {
        iv: sealed.iv,
        ciphertext_and_tag: sealed.ciphertext_and_tag,
        wrapped_content_key: sealed.wrapped_content_key,
    })?)
}

fn open_decoded(
    key: &SecretKey,
    external_aad: &[u8],
    object: EncryptedObject,
) -> Result<Plaintext, VaultError> {
    let aad = v1::enc_structure(external_aad);
    let content = SealedContent {
        iv: object.iv,
        ciphertext_and_tag: object.ciphertext_and_tag,
        wrapped_content_key: object.wrapped_content_key,
    };
    Ok(open_content(key, &aad, &content)?)
}

/// Authenticate and decrypt one encoded object. For interoperability tests.
#[doc(hidden)]
pub fn open_object(
    key: &SecretKey,
    external_aad: &[u8],
    bytes: &[u8],
) -> Result<Plaintext, VaultError> {
    open_decoded(key, external_aad, v1::decode_object(bytes)?)
}
