use super::*;
use argon2::{AssociatedData, ParamsBuilder};

#[test]
fn rfc_9106_argon2id_vector() {
    // RFC 9106 section 5.3 includes test-only secret and associated data.
    let mut builder = ParamsBuilder::new();
    builder
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .output_len(32)
        .data(AssociatedData::new(&[4; 12]).unwrap());
    let engine = Argon2::new_with_secret(
        &[3; 8],
        Algorithm::Argon2id,
        Version::V0x13,
        builder.build().unwrap(),
    )
    .unwrap();
    let key = derive_argon2_key(&engine, &[1; 32], &[2; 16]).unwrap();
    assert_eq!(
        key.expose_secret(),
        &[
            0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b,
            0x53, 0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9,
            0x6b, 0x01, 0xe6, 0x59
        ]
    );
}

#[test]
fn argon2id_rejects_invalid_and_excessive_work() {
    for (memory, passes, lanes) in [
        (0, 1, 1),
        (8, 0, 1),
        (8, 1, 0),
        (8, 1, 2),
        (256 * 1024 + 1, 1, 1),
        (64, 11, 1),
        (72, 1, 9),
    ] {
        assert_eq!(
            Argon2idParams::new(memory, passes, lanes),
            Err(CryptoError::InvalidKdfParameters)
        );
    }
}

#[test]
fn passphrase_derivation_uses_salt() {
    let params = Argon2idParams::new(32, 2, 1).unwrap();
    let first = derive_passphrase_key(b"synthetic", &[2; 16], &params).unwrap();
    let repeated = derive_passphrase_key(b"synthetic", &[2; 16], &params).unwrap();
    let changed = derive_passphrase_key(b"synthetic", &[3; 16], &params).unwrap();
    assert_eq!(first.expose_secret(), repeated.expose_secret());
    assert_ne!(first.expose_secret(), changed.expose_secret());
}

#[test]
fn rfc_5869_hkdf_sha256_vector() {
    // RFC 5869 A.1, test case 1.
    let mut output = [0; 42];
    hkdf_expand(
        &[0x0b; 22],
        Some(&[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ]),
        &[0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9],
        &mut output,
    )
    .unwrap();
    assert_eq!(
        output,
        [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65
        ]
    );
}

#[test]
fn hkdf_separates_purposes() {
    let root = SecretKey::from_bytes([7; 32]);
    let record = derive_subkey(&root, None, b"test:record").unwrap();
    let wrap = derive_subkey(&root, None, b"test:wrap").unwrap();
    assert_ne!(record.expose_secret(), wrap.expose_secret());
}

#[test]
fn aes_256_gcm_known_answer() {
    // GCM submission test case 14, as archived in BoringSSL's aes_256_gcm_tests.txt.
    let key = SecretKey::from_bytes([0; 32]);
    let nonce = [0; 12];
    let data = [0; 16];
    let expected = [
        0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d,
        0x18, 0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a,
        0xb9, 0x19,
    ];
    assert_eq!(seal(&key, &nonce, b"", &data).unwrap(), expected);
    assert_eq!(
        open(&key, &nonce, b"", &expected).unwrap().expose_secret(),
        &data
    );
}

#[test]
fn aes_256_gcm_rejects_modified_inputs() {
    let key = SecretKey::from_bytes([3; 32]);
    let nonce = [4; 12];
    let aad = b"synthetic metadata";
    let secret = b"synthetic plaintext";
    let sealed = seal(&key, &nonce, aad, secret).unwrap();
    assert_eq!(
        open(&key, &nonce, aad, &sealed).unwrap().expose_secret(),
        secret
    );
    assert_eq!(
        open(&key, &nonce, b"different metadata", &sealed).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    assert_eq!(
        open(&key, &[5; 12], aad, &sealed).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    let wrong_key = SecretKey::from_bytes([4; 32]);
    assert_eq!(
        open(&wrong_key, &nonce, aad, &sealed).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    for index in [0, sealed.len() - 1] {
        let mut changed = sealed.clone();
        changed[index] ^= 1;
        assert_eq!(
            open(&key, &nonce, aad, &changed).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }
    assert_eq!(
        open(&key, &nonce, aad, &[0; 15]).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
}

#[test]
fn secrets_use_redacted_debug() {
    let key = SecretKey::from_bytes([3; 32]);
    let nonce = [4; 12];
    let encrypted = seal(&key, &nonce, b"", b"synthetic secret").unwrap();
    let opened = open(&key, &nonce, b"", &encrypted).unwrap();
    assert_eq!(format!("{key:?}"), "SecretKey([redacted])");
    assert_eq!(format!("{opened:?}"), "Plaintext([redacted])");
}

#[test]
fn os_randomness_generates_a_key() {
    SecretKey::generate().expect("operating system randomness");
}

#[test]
fn random_failure_clears_partially_filled_output() {
    let mut bytes = [0; 8];
    let result = fill_random_with(&mut bytes, |target| {
        target[..2].copy_from_slice(&[1, 2]);
        Err(())
    });
    assert_eq!(result, Err(CryptoError::RandomnessUnavailable));
    assert_eq!(bytes, [0; 8]);
}
#[test]
fn content_sealing_uses_a_fresh_key_for_each_attempt() {
    let kek = SecretKey::from_bytes([0x53; 32]);
    let aad = b"test COSE Enc_structure";
    let plaintext = b"synthetic record";
    let first = seal_content(&kek, aad, plaintext).unwrap();
    let second = seal_content(&kek, aad, plaintext).unwrap();
    assert_ne!(first.wrapped_content_key, second.wrapped_content_key);
    for content in [first, second] {
        assert_eq!(
            open_content(&kek, aad, &content).unwrap().expose_secret(),
            plaintext
        );
        assert!(matches!(
            open_content(&kek, b"different context", &content),
            Err(CryptoError::AuthenticationFailed)
        ));
    }
}

#[test]
fn sha256_fips_180_vectors() {
    // FIPS 180-2 appendix B.1 ("abc") and the empty message.
    assert_eq!(
        sha256(b"abc"),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad
        ]
    );
    assert_eq!(
        sha256(b""),
        [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55
        ]
    );
}
