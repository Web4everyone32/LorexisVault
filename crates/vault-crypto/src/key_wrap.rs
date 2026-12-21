use aes_kw::{KeyInit, KwAes256, KwpAes256};

use crate::{CryptoError, SecretKey};
use zeroize::Zeroizing;

/// Explicit AES-256 key wrap algorithm. Select it from the authenticated suite.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyWrapAlgorithm {
    /// AES Key Wrap using the default RFC 3394 IV (A256KW).
    Aes256Kw,
    /// AES Key Wrap with Padding using the RFC 5649 alternate IV.
    Aes256Kwp,
}

/// Wrap a 32-byte key using a dedicated key-encryption key.
///
/// These algorithms authenticate the wrapped bytes. Callers must separately
/// authenticate the surrounding metadata, algorithm choice, and purpose.
pub fn wrap_key(
    algorithm: KeyWrapAlgorithm,
    wrapping_key: &SecretKey,
    key: &SecretKey,
) -> Result<[u8; 40], CryptoError> {
    let mut wrapped = Zeroizing::new([0; 40]);
    let kek = wrapping_key.expose_secret().into();
    let secret = key.expose_secret();
    match algorithm {
        KeyWrapAlgorithm::Aes256Kw => KwAes256::new(kek).wrap_key(secret, &mut wrapped[..]),
        KeyWrapAlgorithm::Aes256Kwp => KwpAes256::new(kek).wrap_key(secret, &mut wrapped[..]),
    }
    .map_err(|_| CryptoError::KeyWrapFailed)?;
    Ok(*wrapped)
}

/// Unwrap and authenticate a 40-byte wrapped key. Releases only a complete
/// 32-byte secret, with the algorithm selected by the caller.
pub fn unwrap_key(
    algorithm: KeyWrapAlgorithm,
    wrapping_key: &SecretKey,
    wrapped: &[u8; 40],
) -> Result<SecretKey, CryptoError> {
    let mut key = SecretKey::from_bytes([0; 32]);
    let kek = wrapping_key.expose_secret().into();
    // KWP can decode fewer than 32 bytes from a 40-byte input. Check the
    // returned length before releasing the key.
    let opened = match algorithm {
        KeyWrapAlgorithm::Aes256Kw => KwAes256::new(kek).unwrap_key(wrapped, &mut key.0[..]),
        KeyWrapAlgorithm::Aes256Kwp => KwpAes256::new(kek).unwrap_key(wrapped, &mut key.0[..]),
    }
    .map_err(|_| CryptoError::AuthenticationFailed)?;
    if opened.len() != 32 {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_3394_section_4_6_vector() {
        let kek = SecretKey::from_bytes([
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ]);
        let data = SecretKey::from_bytes([
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
            0x0c, 0x0d, 0x0e, 0x0f,
        ]);
        let expected = [
            0x28, 0xC9, 0xF4, 0x04, 0xC4, 0xB8, 0x10, 0xF4, 0xCB, 0xCC, 0xB3, 0x5C, 0xFB, 0x87,
            0xF8, 0x26, 0x3F, 0x57, 0x86, 0xE2, 0xD8, 0x0E, 0xD3, 0x26, 0xCB, 0xC7, 0xF0, 0xE7,
            0x1A, 0x99, 0xF4, 0x3B, 0xFB, 0x98, 0x8B, 0x9B, 0x7A, 0x02, 0xDD, 0x21,
        ];
        let algorithm = KeyWrapAlgorithm::Aes256Kw;
        assert_eq!(wrap_key(algorithm, &kek, &data).unwrap(), expected);
        assert_eq!(
            unwrap_key(algorithm, &kek, &expected)
                .unwrap()
                .expose_secret(),
            data.expose_secret()
        );
    }

    #[test]
    fn wycheproof_kwp_vector_167() {
        // C2SP/wycheproof, testvectors_v1/aes_kwp_test.json, tcId 167.
        let kek = SecretKey::from_bytes([
            0x38, 0xe1, 0xb1, 0xd0, 0x75, 0xd9, 0xd8, 0x52, 0xb9, 0xa6, 0xc0, 0x1c, 0x8f, 0xf6,
            0x96, 0x5a, 0xf0, 0x1b, 0xac, 0x45, 0x7a, 0x4e, 0x33, 0x9a, 0xe3, 0xe1, 0xd7, 0xb2,
            0xff, 0xac, 0xc0, 0xcd,
        ]);
        let data = SecretKey::from_bytes([
            0x80, 0xad, 0x68, 0x20, 0xf1, 0xc9, 0x09, 0x81, 0xe2, 0xca, 0x42, 0xb8, 0x17, 0xa3,
            0x45, 0xc1, 0x17, 0x9d, 0x0a, 0x11, 0xd8, 0xe2, 0x3a, 0x8a, 0xdc, 0x05, 0x05, 0xe1,
            0x3d, 0x87, 0x29, 0x5a,
        ]);
        let expected = [
            0xb6, 0x3b, 0x7e, 0x0f, 0xec, 0x7e, 0x31, 0x58, 0x16, 0x23, 0x3d, 0xb6, 0x75, 0x8f,
            0xd3, 0xe7, 0x44, 0xb9, 0xf6, 0xa4, 0x08, 0x62, 0xbd, 0xf8, 0x66, 0x48, 0x7e, 0x53,
            0xbc, 0xb9, 0x50, 0xd8, 0xb2, 0x64, 0x92, 0x69, 0xe5, 0x1b, 0x44, 0x75,
        ];
        let algorithm = KeyWrapAlgorithm::Aes256Kwp;
        assert_eq!(wrap_key(algorithm, &kek, &data).unwrap(), expected);
        assert_eq!(
            unwrap_key(algorithm, &kek, &expected)
                .unwrap()
                .expose_secret(),
            data.expose_secret()
        );
    }

    #[test]
    fn unwrap_rejects_wrong_key_algorithm_and_modified_bytes() {
        let kek = SecretKey::from_bytes([1; 32]);
        let data = SecretKey::from_bytes([2; 32]);
        let wrong_kek = SecretKey::from_bytes([3; 32]);
        let kw = KeyWrapAlgorithm::Aes256Kw;
        let kwp = KeyWrapAlgorithm::Aes256Kwp;
        for (algorithm, other_algorithm) in [(kw, kwp), (kwp, kw)] {
            let mut wrapped = wrap_key(algorithm, &kek, &data).unwrap();
            assert_eq!(
                unwrap_key(algorithm, &wrong_kek, &wrapped).unwrap_err(),
                CryptoError::AuthenticationFailed
            );
            assert_eq!(
                unwrap_key(other_algorithm, &kek, &wrapped).unwrap_err(),
                CryptoError::AuthenticationFailed
            );
            wrapped[20] ^= 1;
            assert_eq!(
                unwrap_key(algorithm, &kek, &wrapped).unwrap_err(),
                CryptoError::AuthenticationFailed
            );
        }
    }

    #[test]
    fn unwrap_kwp_rejects_valid_shorter_plaintext_with_same_wrapped_length() {
        let kek = SecretKey::from_bytes([1; 32]);
        let mut wrapped = [0; 40];
        KwpAes256::new(kek.expose_secret().into())
            .wrap_key(&[2; 31], &mut wrapped)
            .unwrap();
        assert_eq!(
            unwrap_key(KeyWrapAlgorithm::Aes256Kwp, &kek, &wrapped).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }
}
