//! Structural types and encoders for the v1 vault profile.
//!
//! This module handles public framing only. It never receives a passphrase or
//! a key. Callers authenticate decoded objects through the cryptographic
//! adapter before trusting any field that the format marks as authenticated.

use std::num::NonZeroU64;

use coset::cbor::Value;
use coset::iana;
use coset::{
    Algorithm, CoseEncrypt, CoseRecipient, EncryptionContext, Header, ProtectedHeader,
    RegisteredLabelWithPrivate, TaggedCborSerializable,
};

use crate::FormatError;
use crate::cbor::{self, MAJOR_BYTES, MAJOR_TAG};

/// Largest encoded manifest or record object.
pub const MAX_OBJECT_BYTES: usize = 16 * 1024 * 1024;
/// Largest number of records in one vault.
pub const MAX_RECORDS: usize = 100_000;
/// Wrapper version of manifest and record plaintexts.
pub const PLAINTEXT_VERSION: u64 = 1;
/// Application format version carried in every external AAD.
pub const FORMAT_VERSION: u64 = 1;

const MAGIC: &str = "LVLT";
const ROLE_MANIFEST: u64 = 0;
const ROLE_RECORD: u64 = 1;
const ROLE_AGENT_STATE: u64 = 2;
const COSE_ENCRYPT_TAG: u64 = 96;
/// Encoded `[bstr16, bstr8, bstr32]` manifest entry length.
const MANIFEST_ENTRY_BYTES: usize = 1 + 17 + 9 + 34;
/// Encoded protected header `{1: 3}` (A256GCM).
const PROTECTED_A256GCM: [u8; 3] = [0xa1, 0x01, 0x03];

/// A nonzero random 16-byte vault identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VaultId([u8; 16]);

/// A nonzero random 16-byte record identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RecordId([u8; 16]);

/// A nonzero random 16-byte identifier of one agent authorization state file.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AgentStateId([u8; 16]);

macro_rules! identifier {
    ($name:ident) => {
        impl $name {
            /// Accept identifier bytes. Generate new identifiers with the OS CSPRNG.
            ///
            /// # Errors
            ///
            /// Returns [`FormatError::InvalidParameters`] for the all-zero value.
            pub fn new(bytes: [u8; 16]) -> Result<Self, FormatError> {
                if bytes == [0; 16] {
                    return Err(FormatError::InvalidParameters);
                }
                Ok(Self(bytes))
            }

            /// Return the stored identifier bytes.
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }
    };
}

identifier!(VaultId);
identifier!(RecordId);
identifier!(AgentStateId);

/// Decode a stored generation: exactly eight big-endian bytes, nonzero.
///
/// # Errors
///
/// Returns [`FormatError::InvalidParameters`] for zero.
pub fn decode_generation(bytes: [u8; 8]) -> Result<NonZeroU64, FormatError> {
    NonZeroU64::new(u64::from_be_bytes(bytes)).ok_or(FormatError::InvalidParameters)
}

/// Encode a generation as its eight-byte stored form.
pub const fn encode_generation(generation: NonZeroU64) -> [u8; 8] {
    generation.get().to_be_bytes()
}

/// The public fields of the passphrase slot row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PassphraseSlot {
    pub salt: [u8; 16],
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
    pub wrapped_key: [u8; 40],
}

impl PassphraseSlot {
    /// Enforce the v1 Argon2id bounds before any derivation.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidParameters`] outside the v1 limits.
    pub fn validate(&self) -> Result<(), FormatError> {
        validate_argon2id(self.memory_kib, self.passes, self.lanes)
    }
}

/// Check v1 Argon2id parameters: 64–256 MiB, 1–6 passes, 1–4 lanes, memory
/// divisible by four times the lanes, and memory times passes at most 768 MiB.
///
/// # Errors
///
/// Returns [`FormatError::InvalidParameters`] outside these limits.
pub fn validate_argon2id(memory_kib: u32, passes: u32, lanes: u32) -> Result<(), FormatError> {
    let in_range = (65_536..=262_144).contains(&memory_kib)
        && (1..=6).contains(&passes)
        && (1..=4).contains(&lanes);
    if !in_range
        || !memory_kib.is_multiple_of(4 * lanes)
        || u64::from(memory_kib) * u64::from(passes) > 786_432
    {
        return Err(FormatError::InvalidParameters);
    }
    Ok(())
}

/// The single `vault_header` row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultHeader {
    pub vault_id: VaultId,
    pub active_generation: NonZeroU64,
    pub sealed_manifest: Vec<u8>,
}

/// One `vault_record` row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordRow {
    pub record_id: RecordId,
    pub generation: NonZeroU64,
    pub envelope: Vec<u8>,
}

/// The complete set of v1 rows, as read from or committed to one transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultSnapshot {
    pub header: VaultHeader,
    pub slot: PassphraseSlot,
    pub records: Vec<RecordRow>,
}

impl VaultSnapshot {
    /// Check counts, sizes, generations, and parameter bounds. This does not
    /// authenticate anything and runs before any key derivation.
    ///
    /// # Errors
    ///
    /// Returns a format error for any structural violation.
    pub fn validate_structure(&self) -> Result<(), FormatError> {
        self.slot.validate()?;
        check_object_len(self.header.sealed_manifest.len())?;
        if self.records.len() > MAX_RECORDS {
            return Err(FormatError::TooLarge);
        }
        let mut ids: Vec<&RecordId> = Vec::new();
        ids.try_reserve_exact(self.records.len())
            .map_err(|_| FormatError::TooLarge)?;
        for record in &self.records {
            check_object_len(record.envelope.len())?;
            if record.generation != self.header.active_generation {
                return Err(FormatError::InvalidSnapshot);
            }
            ids.push(&record.record_id);
        }
        ids.sort_unstable();
        if ids.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(FormatError::InvalidSnapshot);
        }
        Ok(())
    }
}

fn check_object_len(len: usize) -> Result<(), FormatError> {
    match len {
        0 => Err(FormatError::Truncated),
        len if len > MAX_OBJECT_BYTES => Err(FormatError::TooLarge),
        _ => Ok(()),
    }
}

/// External AAD of the manifest, binding it to the vault and its slot.
pub fn manifest_context(
    vault_id: &VaultId,
    generation: NonZeroU64,
    slot: &PassphraseSlot,
) -> Vec<u8> {
    encode_value(&Value::Array(vec![
        Value::Text(MAGIC.into()),
        FORMAT_VERSION.into(),
        ROLE_MANIFEST.into(),
        Value::Bytes(vault_id.0.to_vec()),
        Value::Bytes(encode_generation(generation).to_vec()),
        Value::Bytes(slot.salt.to_vec()),
        slot.memory_kib.into(),
        slot.passes.into(),
        slot.lanes.into(),
        Value::Bytes(slot.wrapped_key.to_vec()),
    ]))
}

/// External AAD of a record, binding it to its role, vault, generation, and id.
pub fn record_context(vault_id: &VaultId, generation: NonZeroU64, record_id: &RecordId) -> Vec<u8> {
    encode_value(&Value::Array(vec![
        Value::Text(MAGIC.into()),
        FORMAT_VERSION.into(),
        ROLE_RECORD.into(),
        Value::Bytes(vault_id.0.to_vec()),
        Value::Bytes(encode_generation(generation).to_vec()),
        Value::Bytes(record_id.0.to_vec()),
    ]))
}

/// External AAD of sealed agent authorization state, binding it to its role,
/// vault, and state file. The object is stored outside the vault file.
pub fn agent_state_context(vault_id: &VaultId, state_id: &AgentStateId) -> Vec<u8> {
    encode_value(&Value::Array(vec![
        Value::Text(MAGIC.into()),
        FORMAT_VERSION.into(),
        ROLE_AGENT_STATE.into(),
        Value::Bytes(vault_id.0.to_vec()),
        Value::Bytes(state_id.0.to_vec()),
    ]))
}

/// The RFC 9052 `Enc_structure` for the v1 protected header and the given
/// external AAD. This is the AEAD associated data for the content layer.
pub fn enc_structure(external_aad: &[u8]) -> Vec<u8> {
    coset::enc_structure_data(
        EncryptionContext::CoseEncrypt,
        ProtectedHeader {
            original_data: Some(PROTECTED_A256GCM.to_vec()),
            header: Header::default(),
        },
        external_aad,
    )
}

fn encode_value(value: &Value) -> Vec<u8> {
    let mut output = Vec::new();
    // Writing to a Vec cannot fail for a Value built from these types.
    coset::cbor::ser::into_writer(value, &mut output).expect("CBOR encoding into a Vec");
    output
}

/// The cryptographic fields of a v1 `COSE_Encrypt` object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptedObject {
    pub iv: [u8; 12],
    pub ciphertext_and_tag: Vec<u8>,
    pub wrapped_content_key: [u8; 40],
}

fn assigned(algorithm: iana::Algorithm) -> Algorithm {
    RegisteredLabelWithPrivate::Assigned(algorithm)
}

/// Encode a tagged v1 `COSE_Encrypt` object.
///
/// # Errors
///
/// Returns [`FormatError::TooLarge`] past the object limit and
/// [`FormatError::Truncated`] for ciphertext shorter than its tag.
pub fn encode_object(object: &EncryptedObject) -> Result<Vec<u8>, FormatError> {
    if object.ciphertext_and_tag.len() < 16 {
        return Err(FormatError::Truncated);
    }
    if object.ciphertext_and_tag.len() > MAX_OBJECT_BYTES {
        return Err(FormatError::TooLarge);
    }
    let cose = CoseEncrypt {
        protected: ProtectedHeader {
            original_data: Some(PROTECTED_A256GCM.to_vec()),
            header: Header {
                alg: Some(assigned(iana::Algorithm::A256GCM)),
                ..Header::default()
            },
        },
        unprotected: Header {
            iv: object.iv.to_vec(),
            ..Header::default()
        },
        ciphertext: Some(object.ciphertext_and_tag.clone()),
        recipients: vec![CoseRecipient {
            protected: ProtectedHeader {
                original_data: Some(Vec::new()),
                header: Header::default(),
            },
            unprotected: Header {
                alg: Some(assigned(iana::Algorithm::A256KW)),
                ..Header::default()
            },
            ciphertext: Some(object.wrapped_content_key.to_vec()),
            recipients: Vec::new(),
        }],
    };
    let encoded = cose.to_tagged_vec().map_err(|_| FormatError::Malformed)?;
    check_object_len(encoded.len())?;
    Ok(encoded)
}

/// Decode a tagged v1 `COSE_Encrypt` object under the exact v1 profile.
///
/// The input must be deterministically encoded, carry only the v1 headers,
/// and contain one A256KW recipient. This does not authenticate the object.
///
/// # Errors
///
/// Returns [`FormatError::UnsupportedVersion`] for another CBOR tag,
/// [`FormatError::UnsupportedAlgorithm`] for another content or key wrap
/// algorithm, and [`FormatError::Malformed`] for any other deviation.
pub fn decode_object(bytes: &[u8]) -> Result<EncryptedObject, FormatError> {
    check_object_len(bytes.len())?;
    let tag = cbor::read_head(bytes)?;
    if tag.major != MAJOR_TAG {
        return Err(FormatError::WrongFormat);
    }
    if tag.value != COSE_ENCRYPT_TAG {
        return Err(FormatError::UnsupportedVersion);
    }
    check_layout(bytes)?;
    // The layout is now fixed, so decoding builds a bounded value tree. The
    // maintained decoder and byte-exact re-encoding then confirm the profile.
    let cose = CoseEncrypt::from_tagged_slice(bytes).map_err(|_| FormatError::Malformed)?;
    if cose
        .clone()
        .to_tagged_vec()
        .map_err(|_| FormatError::Malformed)?
        != bytes
    {
        return Err(FormatError::Malformed);
    }

    if cose.protected.header.alg != Some(assigned(iana::Algorithm::A256GCM)) {
        return Err(FormatError::UnsupportedAlgorithm);
    }
    if cose.protected.original_data.as_deref() != Some(&PROTECTED_A256GCM[..]) {
        return Err(FormatError::Malformed);
    }
    let iv = only_iv(&cose.unprotected)?;
    let ciphertext_and_tag = cose.ciphertext.ok_or(FormatError::Malformed)?;
    if ciphertext_and_tag.len() < 16 {
        return Err(FormatError::Truncated);
    }

    let [recipient] =
        <[CoseRecipient; 1]>::try_from(cose.recipients).map_err(|_| FormatError::Malformed)?;
    if recipient.protected.original_data.as_deref() != Some(&[][..]) {
        return Err(FormatError::Malformed);
    }
    let mut unprotected = recipient.unprotected;
    if unprotected.alg.take() != Some(assigned(iana::Algorithm::A256KW)) {
        return Err(FormatError::UnsupportedAlgorithm);
    }
    if !unprotected.is_empty() || !recipient.recipients.is_empty() {
        return Err(FormatError::Malformed);
    }
    let wrapped_content_key = recipient
        .ciphertext
        .and_then(|wrapped| <[u8; 40]>::try_from(wrapped).ok())
        .ok_or(FormatError::Malformed)?;

    Ok(EncryptedObject {
        iv,
        ciphertext_and_tag,
        wrapped_content_key,
    })
}

/// Encoded recipient prefix `[[h'', {1: ` before the key wrap algorithm.
const RECIPIENT_PREFIX: [u8; 5] = [0x81, 0x83, 0x40, 0xa1, 0x01];
/// Encoded A256KW label value (-5).
const ALG_A256KW: u8 = 0x24;
/// Encoded protected header byte string prefix `h'a101` before the algorithm.
const PROTECTED_PREFIX: [u8; 4] = [0x84, 0x43, 0xa1, 0x01];

/// Check the fixed v1 byte layout before any general CBOR decoding, so a
/// hostile object cannot expand into a large decoded value tree. Only the
/// ciphertext length varies.
fn check_layout(bytes: &[u8]) -> Result<(), FormatError> {
    let take = |offset: usize, len: usize| {
        bytes
            .get(offset..offset + len)
            .ok_or(FormatError::Truncated)
    };
    // Tag 96 occupies the first two bytes, as checked by the caller.
    if take(2, 4)? != PROTECTED_PREFIX {
        return Err(FormatError::Malformed);
    }
    if take(6, 1)? != [PROTECTED_A256GCM[2]] {
        return Err(FormatError::UnsupportedAlgorithm);
    }
    if take(7, 3)? != [0xa1, 0x05, 0x4c] {
        return Err(FormatError::Malformed);
    }
    take(10, 12)?;
    let rest = &bytes[22..];
    let head = cbor::read_head(rest)?;
    if head.major != MAJOR_BYTES {
        return Err(FormatError::Malformed);
    }
    let recipient = usize::try_from(head.value)
        .ok()
        .and_then(|len| head.len.checked_add(len))
        .and_then(|end| rest.get(end..))
        .ok_or(FormatError::Truncated)?;
    if head.value < 16 {
        return Err(FormatError::Truncated);
    }
    if recipient.get(..5) != Some(&RECIPIENT_PREFIX[..]) {
        return Err(FormatError::Malformed);
    }
    if recipient.get(5) != Some(&ALG_A256KW) {
        return Err(FormatError::UnsupportedAlgorithm);
    }
    if recipient.len() != 48 || recipient[6..8] != [0x58, 0x28] {
        return Err(FormatError::Malformed);
    }
    Ok(())
}

fn only_iv(header: &Header) -> Result<[u8; 12], FormatError> {
    let iv = <[u8; 12]>::try_from(header.iv.as_slice()).map_err(|_| FormatError::Malformed)?;
    let rest = Header {
        iv: Vec::new(),
        ..header.clone()
    };
    if !rest.is_empty() {
        return Err(FormatError::Malformed);
    }
    Ok(iv)
}

/// One authenticated manifest entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestEntry {
    pub record_id: RecordId,
    pub generation: NonZeroU64,
    /// SHA-256 of the exact stored record object bytes.
    pub digest: [u8; 32],
}

/// Encode manifest plaintext `[1, [[record_id, generation, digest], ...]]`.
///
/// # Errors
///
/// Returns [`FormatError::InvalidSnapshot`] unless entries are strictly
/// ordered by record identifier, and [`FormatError::TooLarge`] past the limit.
pub fn encode_manifest(entries: &[ManifestEntry]) -> Result<Vec<u8>, FormatError> {
    if entries.len() > MAX_RECORDS {
        return Err(FormatError::TooLarge);
    }
    if entries
        .windows(2)
        .any(|pair| pair[0].record_id >= pair[1].record_id)
    {
        return Err(FormatError::InvalidSnapshot);
    }
    let rows = entries
        .iter()
        .map(|entry| {
            Value::Array(vec![
                Value::Bytes(entry.record_id.0.to_vec()),
                Value::Bytes(encode_generation(entry.generation).to_vec()),
                Value::Bytes(entry.digest.to_vec()),
            ])
        })
        .collect();
    Ok(encode_value(&Value::Array(vec![
        PLAINTEXT_VERSION.into(),
        Value::Array(rows),
    ])))
}

/// Decode authenticated manifest plaintext under the v1 rules.
///
/// # Errors
///
/// Returns [`FormatError::UnsupportedVersion`] for another wrapper version and
/// [`FormatError::Malformed`] for a non-deterministic or invalid encoding.
pub fn decode_manifest(plaintext: &[u8]) -> Result<Vec<ManifestEntry>, FormatError> {
    check_object_len(plaintext.len())?;
    let rows_part = cbor::versioned_pair(plaintext, PLAINTEXT_VERSION)?;
    // Each entry encodes to exactly 61 bytes, so the declared count fixes the
    // total length before the general decoder runs.
    let rows_head = cbor::read_head(rows_part)?;
    if rows_head.major != cbor::MAJOR_ARRAY {
        return Err(FormatError::Malformed);
    }
    let count = usize::try_from(rows_head.value).map_err(|_| FormatError::TooLarge)?;
    if count > MAX_RECORDS {
        return Err(FormatError::TooLarge);
    }
    if rows_part.len() != rows_head.len + count * MANIFEST_ENTRY_BYTES {
        return Err(FormatError::Malformed);
    }
    // Pin each entry's fixed heads so the decoded tree stays small.
    let template_matches = rows_part[rows_head.len..]
        .as_chunks::<MANIFEST_ENTRY_BYTES>()
        .0
        .iter()
        .all(|entry| {
            entry[0] == 0x83
                && entry[1] == 0x50
                && entry[18] == 0x48
                && entry[27..29] == [0x58, 0x20]
        });
    if !template_matches {
        return Err(FormatError::Malformed);
    }
    let value: Value =
        coset::cbor::de::from_reader(plaintext).map_err(|_| FormatError::Malformed)?;
    if encode_value(&value) != plaintext {
        return Err(FormatError::Malformed);
    }
    let rows = match value {
        Value::Array(mut items) if items.len() == 2 => match items.pop() {
            Some(Value::Array(rows)) => rows,
            _ => return Err(FormatError::Malformed),
        },
        _ => return Err(FormatError::Malformed),
    };
    if rows.len() > MAX_RECORDS {
        return Err(FormatError::TooLarge);
    }
    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        let Value::Array(fields) = row else {
            return Err(FormatError::Malformed);
        };
        let [record_id, generation, digest] =
            <[Value; 3]>::try_from(fields).map_err(|_| FormatError::Malformed)?;
        let entry = ManifestEntry {
            record_id: RecordId::new(fixed_bytes(record_id)?)?,
            generation: decode_generation(fixed_bytes(generation)?)?,
            digest: fixed_bytes(digest)?,
        };
        if entries
            .last()
            .is_some_and(|last: &ManifestEntry| last.record_id >= entry.record_id)
        {
            return Err(FormatError::Malformed);
        }
        entries.push(entry);
    }
    Ok(entries)
}

fn fixed_bytes<const N: usize>(value: Value) -> Result<[u8; N], FormatError> {
    match value {
        Value::Bytes(bytes) => <[u8; N]>::try_from(bytes).map_err(|_| FormatError::Malformed),
        _ => Err(FormatError::Malformed),
    }
}

/// Encode record plaintext `[1, contents]` into a caller-owned buffer so the
/// caller controls wiping of the secret contents.
///
/// # Errors
///
/// Returns [`FormatError::TooLarge`] past the object limit or if the buffer
/// cannot be reserved.
pub fn encode_record_plaintext(contents: &[u8], output: &mut Vec<u8>) -> Result<(), FormatError> {
    // Two wrapper bytes plus at most a five-byte length head below 16 MiB.
    let total = contents
        .len()
        .checked_add(7)
        .filter(|&total| total <= MAX_OBJECT_BYTES)
        .ok_or(FormatError::TooLarge)?;
    output.clear();
    output
        .try_reserve_exact(total)
        .map_err(|_| FormatError::TooLarge)?;
    output.extend_from_slice(&[0x82, 0x01]);
    cbor::write_head(output, MAJOR_BYTES, contents.len() as u64);
    output.extend_from_slice(contents);
    Ok(())
}

/// Borrow the opaque contents of authenticated record plaintext.
///
/// # Errors
///
/// Returns [`FormatError::UnsupportedVersion`] for another wrapper version and
/// [`FormatError::Malformed`] for anything other than `[1, bstr]`.
pub fn decode_record_plaintext(plaintext: &[u8]) -> Result<&[u8], FormatError> {
    let rest = cbor::versioned_pair(plaintext, PLAINTEXT_VERSION)?;
    let head = cbor::read_head(rest)?;
    let contents = &rest[head.len..];
    if head.major != MAJOR_BYTES || head.value != contents.len() as u64 {
        return Err(FormatError::Malformed);
    }
    Ok(contents)
}
