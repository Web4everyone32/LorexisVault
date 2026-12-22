//! Interoperability with the independently generated Python v1 vector, and a
//! Rust-written vault that `cose_fixture.py --verify-rust` checks in turn.

use std::fmt::Write as _;
use std::num::NonZeroU64;
use std::path::PathBuf;

use vault_core::{KdfProfile, Staged, UnlockedVault, open_object};
use vault_crypto::{
    Argon2idParams, KeyWrapAlgorithm, SecretKey, derive_passphrase_key, sha256, unwrap_key,
};
use vault_format::v1::{
    self, PassphraseSlot, RecordId, RecordRow, VaultHeader, VaultId, VaultSnapshot,
};

const FIXTURE: &str = include_str!("../../vault-format/tests/fixtures/v1-cose-synthetic.json");
const PASSPHRASE: &str = "public synthetic fixture passphrase";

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

fn fixture_snapshot() -> VaultSnapshot {
    let generation = v1::decode_generation(array("generation")).unwrap();
    VaultSnapshot {
        header: VaultHeader {
            vault_id: VaultId::new(array("vault_id")).unwrap(),
            active_generation: generation,
            sealed_manifest: hex("manifest_cose"),
        },
        slot: PassphraseSlot {
            salt: array("salt"),
            memory_kib: 65536,
            passes: 3,
            lanes: 1,
            wrapped_key: array("wrapped_key"),
        },
        records: vec![RecordRow {
            record_id: RecordId::new(array("record_id")).unwrap(),
            generation,
            envelope: hex("record_cose"),
        }],
    }
}

#[test]
fn rust_opens_independent_objects_with_the_fixture_vault_key() {
    let vault_key = SecretKey::from_bytes(array("vault_key"));
    let record = open_object(&vault_key, &hex("record_external_aad"), &hex("record_cose")).unwrap();
    assert_eq!(record.expose_secret(), hex("record_plaintext"));
    let manifest = open_object(
        &vault_key,
        &hex("manifest_external_aad"),
        &hex("manifest_cose"),
    )
    .unwrap();
    assert_eq!(manifest.expose_secret(), hex("manifest_plaintext"));
    let entries = v1::decode_manifest(manifest.expose_secret()).unwrap();
    assert_eq!(entries[0].digest, sha256(&hex("record_cose")));
    // The record context does not open the manifest, and vice versa.
    assert!(
        open_object(
            &vault_key,
            &hex("manifest_external_aad"),
            &hex("record_cose")
        )
        .is_err()
    );
    assert!(
        open_object(
            &vault_key,
            &hex("record_external_aad"),
            &hex("manifest_cose")
        )
        .is_err()
    );
}

#[test]
fn rust_derives_and_unwraps_the_independent_slot() {
    let params = Argon2idParams::new(65536, 3, 1).unwrap();
    let slot_key = derive_passphrase_key(PASSPHRASE.as_bytes(), &array("salt"), &params).unwrap();
    assert_eq!(slot_key.expose_secret().to_vec(), hex("slot_key"));
    let vault_key = unwrap_key(
        KeyWrapAlgorithm::Aes256Kwp,
        &slot_key,
        &array("wrapped_key"),
    )
    .unwrap();
    assert_eq!(vault_key.expose_secret().to_vec(), hex("vault_key"));
}

#[test]
fn rust_unlocks_the_independent_vault_end_to_end() {
    let snapshot = fixture_snapshot();
    let session = UnlockedVault::unlock(&snapshot, PASSPHRASE.as_bytes()).unwrap();
    let record_id = RecordId::new(array("record_id")).unwrap();
    assert_eq!(
        session
            .read_record(&snapshot, &record_id)
            .unwrap()
            .expose_secret(),
        b"synthetic record bytes"
    );
    assert_eq!(session.generation().get(), 1);
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").unwrap();
        out
    })
}

/// Write a Rust-created synthetic vault for the independent Python checker.
#[test]
fn rust_writes_a_vault_for_independent_verification() {
    let passphrase = b"public synthetic rust passphrase";
    let Staged { snapshot, session } =
        UnlockedVault::create(passphrase, KdfProfile::V1_MINIMUM).unwrap();
    let (record_id, staged) = session
        .insert_record(&snapshot, b"synthetic rust record")
        .unwrap();
    let snapshot = staged.snapshot;
    let record = &snapshot.records[0];
    assert_eq!(record.record_id, record_id);
    assert_eq!(record.generation, NonZeroU64::MIN);
    let json = format!(
        concat!(
            "{{\n  \"passphrase\": \"{}\",\n  \"argon2id\": [{}, {}, {}],\n",
            "  \"hex\": {{\n    \"vault_id\": \"{}\",\n    \"generation\": \"{}\",\n",
            "    \"salt\": \"{}\",\n    \"wrapped_key\": \"{}\",\n",
            "    \"manifest_cose\": \"{}\",\n    \"record_id\": \"{}\",\n",
            "    \"record_cose\": \"{}\",\n    \"record_contents\": \"{}\"\n  }}\n}}\n"
        ),
        std::str::from_utf8(passphrase).unwrap(),
        snapshot.slot.memory_kib,
        snapshot.slot.passes,
        snapshot.slot.lanes,
        to_hex(snapshot.header.vault_id.as_bytes()),
        to_hex(&v1::encode_generation(snapshot.header.active_generation)),
        to_hex(&snapshot.slot.salt),
        to_hex(&snapshot.slot.wrapped_key),
        to_hex(&snapshot.header.sealed_manifest),
        to_hex(record.record_id.as_bytes()),
        to_hex(&record.envelope),
        to_hex(b"synthetic rust record"),
    );
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::write(directory.join("rust-v1-vault.json"), json).unwrap();
}
