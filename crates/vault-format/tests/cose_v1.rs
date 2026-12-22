//! v1 COSE codec checks against the independently generated Python vector.

use std::num::NonZeroU64;

use vault_format::FormatError;
use vault_format::v1::{
    self, EncryptedObject, ManifestEntry, PassphraseSlot, RecordId, VaultId, decode_manifest,
    decode_object, decode_record_plaintext, enc_structure, encode_manifest, encode_object,
    encode_record_plaintext, manifest_context, record_context,
};

const FIXTURE: &str = include_str!("fixtures/v1-cose-synthetic.json");

fn hex(name: &str) -> Vec<u8> {
    let key = format!("\"{name}\": \"");
    let start = FIXTURE.find(&key).expect("fixture field") + key.len();
    let text = &FIXTURE[start..start + FIXTURE[start..].find('"').unwrap()];
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(name: &str) -> [u8; N] {
    hex(name).try_into().unwrap()
}

fn slot() -> PassphraseSlot {
    PassphraseSlot {
        salt: array("salt"),
        memory_kib: 65536,
        passes: 3,
        lanes: 1,
        wrapped_key: array("wrapped_key"),
    }
}

fn ids() -> (VaultId, RecordId, NonZeroU64) {
    (
        VaultId::new(array("vault_id")).unwrap(),
        RecordId::new(array("record_id")).unwrap(),
        v1::decode_generation(array("generation")).unwrap(),
    )
}

#[test]
fn contexts_match_independent_vector() {
    let (vault_id, record_id, generation) = ids();
    assert_eq!(
        record_context(&vault_id, generation, &record_id),
        hex("record_external_aad")
    );
    assert_eq!(
        manifest_context(&vault_id, generation, &slot()),
        hex("manifest_external_aad")
    );
    // ["Encrypt", h'a10103', external_aad] per RFC 9052 section 5.3.
    let aad = enc_structure(&[0xaa]);
    assert_eq!(
        aad,
        [
            0x83, 0x67, b'E', b'n', b'c', b'r', b'y', b'p', b't', 0x43, 0xa1, 0x01, 0x03, 0x41,
            0xaa
        ]
    );
}

#[test]
fn fixture_objects_decode_and_reencode_exactly() {
    for name in ["record_cose", "manifest_cose"] {
        let bytes = hex(name);
        let object = decode_object(&bytes).unwrap();
        assert_eq!(encode_object(&object).unwrap(), bytes, "{name}");
    }
    let record = decode_object(&hex("record_cose")).unwrap();
    assert_eq!(record.iv.to_vec(), hex("record_iv"));
}

#[test]
fn fixture_plaintexts_decode() {
    let (_, record_id, generation) = ids();
    let entries = decode_manifest(&hex("manifest_plaintext")).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].record_id, record_id);
    assert_eq!(entries[0].generation, generation);
    assert_eq!(
        encode_manifest(&entries).unwrap(),
        hex("manifest_plaintext")
    );
    assert_eq!(
        decode_record_plaintext(&hex("record_plaintext")).unwrap(),
        b"synthetic record bytes"
    );
    let mut encoded = Vec::new();
    encode_record_plaintext(b"synthetic record bytes", &mut encoded).unwrap();
    assert_eq!(encoded, hex("record_plaintext"));
}

fn sample() -> Vec<u8> {
    hex("record_cose")
}

#[test]
fn rejects_unknown_tag_and_untagged_input() {
    let mut bytes = sample();
    bytes[1] = 0x61; // tag 97, COSE_Mac
    assert_eq!(decode_object(&bytes), Err(FormatError::UnsupportedVersion));
    assert_eq!(decode_object(&sample()[2..]), Err(FormatError::WrongFormat));
    // Non-minimal encoding of tag 96.
    let mut long = vec![0xd9, 0x00, 0x60];
    long.extend_from_slice(&sample()[2..]);
    assert_eq!(decode_object(&long), Err(FormatError::Malformed));
}

#[test]
fn rejects_alternate_content_and_wrap_algorithms() {
    let original = sample();
    // Protected header {1: 1} (A128GCM).
    let mut a128 = original.clone();
    a128[6] = 0x01;
    assert_eq!(decode_object(&a128), Err(FormatError::UnsupportedAlgorithm));
    // Recipient {1: -3} (A128KW) in place of {1: -5}.
    let position = original
        .windows(3)
        .position(|w| w == [0xa1, 0x01, 0x24])
        .unwrap();
    let mut a128kw = original;
    a128kw[position + 2] = 0x22;
    assert_eq!(
        decode_object(&a128kw),
        Err(FormatError::UnsupportedAlgorithm)
    );
}

#[test]
fn rejects_truncation_trailing_data_and_oversize() {
    let bytes = sample();
    for len in [0, 1, 2, 10, bytes.len() - 1] {
        assert!(decode_object(&bytes[..len]).is_err(), "length {len}");
    }
    let mut trailing = bytes.clone();
    trailing.push(0x00);
    assert_eq!(decode_object(&trailing), Err(FormatError::Malformed));
    let oversize = vec![0xd8; v1::MAX_OBJECT_BYTES + 1];
    assert_eq!(decode_object(&oversize), Err(FormatError::TooLarge));
}

/// Build an object from raw CBOR pieces to test individual profile rules.
fn assemble(protected: &[u8], unprotected: &[u8], ciphertext: &[u8], recipients: &[u8]) -> Vec<u8> {
    let mut out = vec![0xd8, 0x60, 0x84];
    out.extend_from_slice(protected);
    out.extend_from_slice(unprotected);
    out.extend_from_slice(ciphertext);
    out.extend_from_slice(recipients);
    out
}

const PROTECTED: &[u8] = &[0x43, 0xa1, 0x01, 0x03];
const CIPHERTEXT: &[u8] = &[0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn unprotected_iv() -> Vec<u8> {
    let mut out = vec![0xa1, 0x05, 0x4c];
    out.extend_from_slice(&[7; 12]);
    out
}

fn recipient(unprotected: &[u8], wrapped_len: u8) -> Vec<u8> {
    let mut out = vec![0x81, 0x83, 0x40];
    out.extend_from_slice(unprotected);
    out.extend_from_slice(&[0x58, wrapped_len]);
    out.extend(std::iter::repeat_n(9, wrapped_len.into()));
    out
}

#[test]
fn hand_built_minimal_object_is_accepted() {
    let bytes = assemble(
        PROTECTED,
        &unprotected_iv(),
        CIPHERTEXT,
        &recipient(&[0xa1, 0x01, 0x24], 40),
    );
    let object = decode_object(&bytes).unwrap();
    assert_eq!(object.iv, [7; 12]);
    assert_eq!(encode_object(&object).unwrap(), bytes);
}

#[test]
fn rejects_profile_deviations() {
    let recipient_ok = recipient(&[0xa1, 0x01, 0x24], 40);
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    // Extra protected label {1: 3, 4: h''}.
    cases.push((
        "extra protected label",
        assemble(
            &[0x45, 0xa2, 0x01, 0x03, 0x04, 0x40],
            &unprotected_iv(),
            CIPHERTEXT,
            &recipient_ok,
        ),
    ));
    // Unprotected key id alongside the IV.
    let mut kid = vec![0xa2, 0x04, 0x41, 0x01, 0x05, 0x4c];
    kid.extend_from_slice(&[7; 12]);
    cases.push((
        "unprotected kid",
        assemble(PROTECTED, &kid, CIPHERTEXT, &recipient_ok),
    ));
    // Short IV.
    let mut short_iv = vec![0xa1, 0x05, 0x4b];
    short_iv.extend_from_slice(&[7; 11]);
    cases.push((
        "short iv",
        assemble(PROTECTED, &short_iv, CIPHERTEXT, &recipient_ok),
    ));
    // Detached ciphertext.
    cases.push((
        "detached",
        assemble(PROTECTED, &unprotected_iv(), &[0xf6], &recipient_ok),
    ));
    // Two recipients.
    let mut two = recipient_ok.clone();
    two[0] = 0x82;
    two.extend_from_slice(&recipient_ok[1..]);
    cases.push((
        "two recipients",
        assemble(PROTECTED, &unprotected_iv(), CIPHERTEXT, &two),
    ));
    // Zero recipients.
    cases.push((
        "no recipients",
        assemble(PROTECTED, &unprotected_iv(), CIPHERTEXT, &[0x80]),
    ));
    // Wrapped key of 32 bytes.
    cases.push((
        "short wrapped key",
        assemble(
            PROTECTED,
            &unprotected_iv(),
            CIPHERTEXT,
            &recipient(&[0xa1, 0x01, 0x24], 32),
        ),
    ));
    // Recipient with a key id.
    cases.push((
        "recipient kid",
        assemble(
            PROTECTED,
            &unprotected_iv(),
            CIPHERTEXT,
            &recipient(&[0xa2, 0x01, 0x24, 0x04, 0x41, 0x01], 40),
        ),
    ));
    // Recipient protected header encoded as an empty map instead of h''.
    let mut empty_map = recipient_ok.clone();
    empty_map.splice(2..3, [0x41, 0xa0]);
    cases.push((
        "recipient protected a0",
        assemble(PROTECTED, &unprotected_iv(), CIPHERTEXT, &empty_map),
    ));
    // Non-minimal ciphertext length head.
    let mut long_len = vec![0x58, 0x10];
    long_len.extend_from_slice(&CIPHERTEXT[1..]);
    cases.push((
        "non-minimal length",
        assemble(PROTECTED, &unprotected_iv(), &long_len, &recipient_ok),
    ));
    // Indefinite-length ciphertext.
    let mut indefinite = vec![0x5f, 0x50];
    indefinite.extend_from_slice(&CIPHERTEXT[1..]);
    indefinite.push(0xff);
    cases.push((
        "indefinite",
        assemble(PROTECTED, &unprotected_iv(), &indefinite, &recipient_ok),
    ));
    // Duplicate unprotected label.
    let mut duplicate = vec![0xa2, 0x05, 0x4c];
    duplicate.extend_from_slice(&[7; 12]);
    duplicate.extend_from_slice(&[0x05, 0x4c]);
    duplicate.extend_from_slice(&[7; 12]);
    cases.push((
        "duplicate label",
        assemble(PROTECTED, &duplicate, CIPHERTEXT, &recipient_ok),
    ));
    // Ciphertext shorter than the tag.
    let short = [0x4f].into_iter().chain([0; 15]).collect::<Vec<u8>>();
    cases.push((
        "short ciphertext",
        assemble(PROTECTED, &unprotected_iv(), &short, &recipient_ok),
    ));

    for (name, bytes) in cases {
        assert!(decode_object(&bytes).is_err(), "{name} was accepted");
    }
}

#[test]
fn huge_declared_lengths_fail_without_allocation() {
    // A byte string and an array each declaring 2^32 - 1 elements.
    for header in [
        vec![
            0xd8, 0x60, 0x84, 0x43, 0xa1, 0x01, 0x03, 0xa0, 0x5a, 0xff, 0xff, 0xff, 0xff,
        ],
        vec![
            0xd8, 0x60, 0x84, 0x43, 0xa1, 0x01, 0x03, 0xa0, 0x40, 0x9a, 0xff, 0xff, 0xff, 0xff,
        ],
    ] {
        assert!(decode_object(&header).is_err());
    }
    for manifest in [
        vec![0x82, 0x01, 0x9b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
        vec![0x82, 0x01, 0x81, 0x83, 0x5a, 0xff, 0xff, 0xff, 0xff],
    ] {
        assert!(decode_manifest(&manifest).is_err());
    }
}

#[test]
fn manifest_rules() {
    let entry = |id: u8| ManifestEntry {
        record_id: RecordId::new([id; 16]).unwrap(),
        generation: NonZeroU64::MIN,
        digest: [id; 32],
    };
    let sorted = encode_manifest(&[entry(1), entry(2)]).unwrap();
    assert_eq!(decode_manifest(&sorted).unwrap(), [entry(1), entry(2)]);
    assert_eq!(
        encode_manifest(&[entry(2), entry(1)]),
        Err(FormatError::InvalidSnapshot)
    );
    assert_eq!(
        encode_manifest(&[entry(1), entry(1)]),
        Err(FormatError::InvalidSnapshot)
    );
    // Swap the two entries in the encoding to produce an unsorted manifest.
    let mut swapped = sorted.clone();
    let half = (swapped.len() - 3) / 2;
    let (first, second) = swapped[3..].split_at_mut(half);
    first.swap_with_slice(second);
    assert_eq!(decode_manifest(&swapped), Err(FormatError::Malformed));
    let mut version_two = sorted.clone();
    version_two[1] = 0x02;
    assert_eq!(
        decode_manifest(&version_two),
        Err(FormatError::UnsupportedVersion)
    );
    let mut trailing = sorted.clone();
    trailing.push(0x00);
    assert_eq!(decode_manifest(&trailing), Err(FormatError::Malformed));
    // Zero record identifier and zero generation.
    let zero_id = [0x82, 0x01, 0x81, 0x83, 0x50]
        .into_iter()
        .chain([0; 16])
        .chain([0x48, 0, 0, 0, 0, 0, 0, 0, 1, 0x58, 0x20])
        .chain([0; 32])
        .collect::<Vec<_>>();
    assert_eq!(
        decode_manifest(&zero_id),
        Err(FormatError::InvalidParameters)
    );
    assert_eq!(decode_manifest(&[0x82, 0x01, 0x80]).unwrap(), []);
    // Correct length but one-byte items instead of the entry template.
    let flat = [0x82, 0x01, 0x81]
        .into_iter()
        .chain([0x00; 61])
        .collect::<Vec<_>>();
    assert_eq!(decode_manifest(&flat), Err(FormatError::Malformed));
}

#[test]
fn record_plaintext_rules() {
    assert_eq!(
        decode_record_plaintext(&[0x82, 0x02, 0x40]),
        Err(FormatError::UnsupportedVersion)
    );
    assert_eq!(
        decode_record_plaintext(&[0x82, 0x01, 0x41]),
        Err(FormatError::Malformed)
    );
    assert_eq!(
        decode_record_plaintext(&[0x82, 0x01, 0x40, 0x00]),
        Err(FormatError::Malformed)
    );
    assert_eq!(
        decode_record_plaintext(&[0x82, 0x01, 0x60]),
        Err(FormatError::Malformed)
    );
    assert_eq!(decode_record_plaintext(&[0x82, 0x01, 0x40]), Ok(&[][..]));
    let large = vec![5; 70_000];
    let mut encoded = Vec::new();
    encode_record_plaintext(&large, &mut encoded).unwrap();
    assert_eq!(decode_record_plaintext(&encoded).unwrap(), &large[..]);
}

#[test]
fn identifiers_generations_and_parameters() {
    assert_eq!(VaultId::new([0; 16]), Err(FormatError::InvalidParameters));
    assert_eq!(RecordId::new([0; 16]), Err(FormatError::InvalidParameters));
    assert_eq!(
        v1::decode_generation([0; 8]),
        Err(FormatError::InvalidParameters)
    );
    let max = v1::decode_generation([0xff; 8]).unwrap();
    assert_eq!(max.get(), u64::MAX);
    assert_eq!(v1::encode_generation(max), [0xff; 8]);
    for (memory, passes, lanes) in [(65536, 1, 1), (262_144, 3, 4), (131_072, 6, 1)] {
        assert_eq!(v1::validate_argon2id(memory, passes, lanes), Ok(()));
    }
    for (memory, passes, lanes) in [
        (65532, 1, 1),
        (262_148, 1, 1),
        (65536, 0, 1),
        (65536, 7, 1),
        (65536, 1, 0),
        (65536, 1, 5),
        (65540, 1, 2),
        (262_144, 4, 1),
    ] {
        assert_eq!(
            v1::validate_argon2id(memory, passes, lanes),
            Err(FormatError::InvalidParameters),
            "{memory} {passes} {lanes}"
        );
    }
}

#[test]
fn encode_rejects_short_ciphertext() {
    let object = EncryptedObject {
        iv: [0; 12],
        ciphertext_and_tag: vec![0; 15],
        wrapped_content_key: [0; 40],
    };
    assert_eq!(encode_object(&object), Err(FormatError::Truncated));
}

#[test]
fn full_size_object_with_many_recipients_is_rejected_before_decoding() {
    // About 16 million one-byte items in a recipients array would expand into
    // a very large decoded tree if the layout were not checked first.
    let mut bytes = vec![0xd8, 0x60, 0x84, 0x43, 0xa1, 0x01, 0x03];
    bytes.extend_from_slice(&unprotected_iv());
    bytes.extend_from_slice(CIPHERTEXT);
    let count = v1::MAX_OBJECT_BYTES - bytes.len() - 5;
    bytes.push(0x9a);
    bytes.extend_from_slice(&u32::try_from(count).unwrap().to_be_bytes());
    bytes.resize(v1::MAX_OBJECT_BYTES, 0x00);
    let started = std::time::Instant::now();
    assert_eq!(decode_object(&bytes), Err(FormatError::Malformed));
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    // A manifest of the same size is decoded only after authentication, and
    // its decoding is bounded by the record limit.
    let mut manifest = vec![0x82, 0x01, 0x9a];
    manifest.extend_from_slice(
        &u32::try_from(v1::MAX_OBJECT_BYTES - 7)
            .unwrap()
            .to_be_bytes(),
    );
    manifest.resize(v1::MAX_OBJECT_BYTES, 0x00);
    assert!(decode_manifest(&manifest).is_err());
}

#[test]
fn agent_state_context_has_its_own_role() {
    let vault = vault_format::v1::VaultId::new([0x11; 16]).unwrap();
    let state = vault_format::v1::AgentStateId::new([0x22; 16]).unwrap();
    // ["LVLT", 1, 2, vault_id, state_id]
    let mut expected = vec![0x85, 0x64];
    expected.extend_from_slice(b"LVLT");
    expected.extend_from_slice(&[0x01, 0x02, 0x50]);
    expected.extend_from_slice(&[0x11; 16]);
    expected.push(0x50);
    expected.extend_from_slice(&[0x22; 16]);
    assert_eq!(
        vault_format::v1::agent_state_context(&vault, &state),
        expected
    );
}
