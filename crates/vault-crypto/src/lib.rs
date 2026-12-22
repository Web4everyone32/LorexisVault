//! Local vault cryptography backed by established libraries.
//!
//! Callers own format context, key separation, and write coordination.
//! Wiping owned buffers cannot erase all compiler, OS, or caller copies.

use std::fmt;

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

mod key_wrap;
pub use key_wrap::{KeyWrapAlgorithm, unwrap_key, wrap_key};

/// A 32-byte secret key. Its owned buffer is wiped on drop.
pub struct SecretKey(Zeroizing<[u8; 32]>);

impl SecretKey {
    /// Import key bytes. The caller owns any copies made before import.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Generate a key using the operating system's random source.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut key = Self::from_bytes([0; 32]);
        fill_random(&mut key.0[..])?;
        Ok(key)
    }

    /// Copy the key into a new wiped buffer without a by-value temporary.
    pub fn duplicate(&self) -> Self {
        let mut copy = Self::from_bytes([0; 32]);
        copy.0.copy_from_slice(&self.0[..]);
        copy
    }

    /// Borrow key bytes for an authorized operation.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([redacted])")
    }
}

/// Authenticated plaintext. Its owned buffer is wiped on drop.
pub struct Plaintext(Zeroizing<Vec<u8>>);

impl Plaintext {
    /// Borrow plaintext for an authorized operation.
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Plaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Plaintext([redacted])")
    }
}

/// Cryptographic failures without secret inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CryptoError {
    InvalidKdfParameters,
    AllocationFailed,
    DerivationFailed,
    RandomnessUnavailable,
    EncryptionFailed,
    KeyWrapFailed,
    AuthenticationFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidKdfParameters => "invalid or unsupported Argon2id parameters",
            Self::AllocationFailed => "could not allocate cryptographic workspace",
            Self::DerivationFailed => "key derivation failed",
            Self::RandomnessUnavailable => "operating system randomness unavailable",
            Self::EncryptionFailed => "encryption failed",
            Self::KeyWrapFailed => "key wrapping failed",
            Self::AuthenticationFailed => "ciphertext authentication failed",
        })
    }
}

impl std::error::Error for CryptoError {}

/// Validated Argon2id v19 work factors for a 32-byte output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Argon2idParams(Params);

impl Argon2idParams {
    /// Cap work at 256 MiB, ten passes, and eight lanes before allocating.
    /// Callers must apply their format's stricter limits and creation profile.
    pub fn new(memory_kib: u32, passes: u32, lanes: u32) -> Result<Self, CryptoError> {
        if memory_kib > 256 * 1024 || passes > 10 || lanes > 8 {
            return Err(CryptoError::InvalidKdfParameters);
        }
        Params::new(memory_kib, passes, lanes, Some(32))
            .map(Self)
            .map_err(|_| CryptoError::InvalidKdfParameters)
    }
}

/// Derive a key from a passphrase and its 16-byte salt using Argon2id v19.
pub fn derive_passphrase_key(
    passphrase: &[u8],
    salt: &[u8; 16],
    params: &Argon2idParams,
) -> Result<SecretKey, CryptoError> {
    let engine = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.0.clone());
    derive_argon2_key(&engine, passphrase, salt)
}

fn derive_argon2_key(
    engine: &Argon2<'_>,
    passphrase: &[u8],
    salt: &[u8; 16],
) -> Result<SecretKey, CryptoError> {
    let mut workspace = Zeroizing::new(Vec::new());
    let block_count = engine.params().block_count();
    workspace
        .try_reserve_exact(block_count)
        .map_err(|_| CryptoError::AllocationFailed)?;
    workspace.resize(block_count, Block::new());
    let mut key = SecretKey::from_bytes([0; 32]);
    engine
        .hash_password_into_with_memory(passphrase, salt, &mut key.0[..], &mut workspace[..])
        .map_err(|_| CryptoError::DerivationFailed)?;
    Ok(key)
}

/// Derive a 32-byte subkey with HKDF-SHA-256 using high-entropy key material.
/// Supply distinct, unambiguous versioned contexts for different purposes.
pub fn derive_subkey(
    key: &SecretKey,
    salt: Option<&[u8]>,
    context: &[u8],
) -> Result<SecretKey, CryptoError> {
    let mut subkey = SecretKey::from_bytes([0; 32]);
    hkdf_expand(key.expose_secret(), salt, context, &mut subkey.0[..])?;
    Ok(subkey)
}

fn hkdf_expand(
    ikm: &[u8],
    salt: Option<&[u8]>,
    context: &[u8],
    output: &mut [u8],
) -> Result<(), CryptoError> {
    let (mut prk, hkdf) = Hkdf::<Sha256>::extract(salt, ikm);
    prk.as_mut_slice().zeroize();
    hkdf.expand(context, output)
        .map_err(|_| CryptoError::DerivationFailed)
}

/// SHA-256 digest of public data, such as stored ciphertext objects.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Fill a buffer from the operating system. A failure clears the buffer.
pub fn fill_random(output: &mut [u8]) -> Result<(), CryptoError> {
    fill_random_with(output, getrandom::fill)
}

fn fill_random_with<E>(
    output: &mut [u8],
    fill: impl FnOnce(&mut [u8]) -> Result<(), E>,
) -> Result<(), CryptoError> {
    fill(output).map_err(|_| {
        output.zeroize();
        CryptoError::RandomnessUnavailable
    })
}

/// Cryptographic fields of a COSE A256GCM object with one A256KW recipient.
pub struct SealedContent {
    pub iv: [u8; 12],
    pub ciphertext_and_tag: Vec<u8>,
    pub wrapped_content_key: [u8; 40],
}

/// Encrypt one object using a fresh content key and IV from the OS.
///
/// The wrapping key belongs to the recipient. Supply the encoded COSE
/// Enc_structure as AAD. Each call makes one encryption attempt with its
/// generated key and returns only the wrapped form. Serialization and
/// validation of COSE headers belong to the caller.
pub fn seal_content(
    wrapping_key: &SecretKey,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<SealedContent, CryptoError> {
    let key = SecretKey::generate()?;
    let mut iv = [0; 12];
    fill_random(&mut iv)?;
    let ciphertext_and_tag = seal(&key, &iv, aad, plaintext)?;
    let wrapped_content_key = wrap_key(KeyWrapAlgorithm::Aes256Kw, wrapping_key, &key)?;
    Ok(SealedContent {
        iv,
        ciphertext_and_tag,
        wrapped_content_key,
    })
}

/// Unwrap and authenticate a COSE object's cryptographic fields after the
/// caller has validated the headers and size and reconstructed its AAD.
pub fn open_content(
    wrapping_key: &SecretKey,
    aad: &[u8],
    content: &SealedContent,
) -> Result<Plaintext, CryptoError> {
    let key = unwrap_key(
        KeyWrapAlgorithm::Aes256Kw,
        wrapping_key,
        &content.wrapped_content_key,
    )?;
    open(&key, &content.iv, aad, &content.ciphertext_and_tag)
}

fn seal(
    key: &SecretKey,
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let length = plaintext
        .len()
        .checked_add(16)
        .ok_or(CryptoError::EncryptionFailed)?;
    let mut ciphertext = Zeroizing::new(Vec::new());
    ciphertext
        .try_reserve_exact(length)
        .map_err(|_| CryptoError::AllocationFailed)?;
    ciphertext.extend_from_slice(plaintext);
    let cipher = Aes256Gcm::new(key.expose_secret().into());
    let tag = cipher
        .encrypt_inout_detached(&Nonce::from(*nonce), aad, ciphertext.as_mut_slice().into())
        .map_err(|_| CryptoError::EncryptionFailed)?;
    ciphertext.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *ciphertext))
}

fn open(
    key: &SecretKey,
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Plaintext, CryptoError> {
    let ciphertext_len = ciphertext_and_tag
        .len()
        .checked_sub(16)
        .ok_or(CryptoError::AuthenticationFailed)?;
    let (ciphertext, tag) = ciphertext_and_tag.split_at(ciphertext_len);
    let tag = Tag::try_from(tag).map_err(|_| CryptoError::AuthenticationFailed)?;
    let mut plaintext = Zeroizing::new(Vec::new());
    plaintext
        .try_reserve_exact(ciphertext_len)
        .map_err(|_| CryptoError::AllocationFailed)?;
    plaintext.extend_from_slice(ciphertext);
    let cipher = Aes256Gcm::new(key.expose_secret().into());
    cipher
        .decrypt_inout_detached(
            &Nonce::from(*nonce),
            aad,
            plaintext.as_mut_slice().into(),
            &tag,
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(Plaintext(plaintext))
}

#[cfg(test)]
mod tests;
