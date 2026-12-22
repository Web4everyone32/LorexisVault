//! Per-record content keys, through storage and at the object level. All keys
//! and contents are synthetic.
//!
//! Each record is a `COSE_Encrypt` object whose single A256KW recipient wraps
//! a fresh content key under the vault key. AES key wrap is deterministic, so
//! under one vault key, different wrapped keys mean different content keys.

mod common;

use std::collections::BTreeSet;

use common::{PASSPHRASE, TestDir, contents, fixture};
use vault_core::{UnlockedVault, VaultError, open_object, seal_object};
use vault_crypto::{CryptoError, SecretKey};
use vault_format::v1::{self, EncryptedObject, RecordId, VaultId};
use vault_storage::VaultStore;

fn object(envelope: &[u8]) -> EncryptedObject {
    v1::decode_object(envelope).unwrap()
}

#[test]
fn stored_records_have_distinct_content_keys() {
    let dir = TestDir::new("keys-distinct");
    let fixture = fixture();
    // Two more records with identical contents.
    let (_, staged) = fixture
        .session
        .insert_record(&fixture.snapshot, &contents("same"))
        .unwrap();
    let (same, staged) = staged
        .session
        .insert_record(&staged.snapshot, &contents("same"))
        .unwrap();
    let store = VaultStore::create(&dir.join("vault.lvault"), &staged.snapshot).unwrap();
    let loaded = store.load().unwrap();
    assert_eq!(loaded.records.len(), 4);

    let objects: Vec<EncryptedObject> = loaded
        .records
        .iter()
        .map(|row| object(&row.envelope))
        .collect();
    let wrapped: BTreeSet<[u8; 40]> = objects.iter().map(|o| o.wrapped_content_key).collect();
    let ivs: BTreeSet<[u8; 12]> = objects.iter().map(|o| o.iv).collect();
    assert_eq!(wrapped.len(), 4);
    assert_eq!(ivs.len(), 4);

    // Rewriting a record with unchanged contents uses a new content key.
    let session = UnlockedVault::unlock(&loaded, PASSPHRASE).unwrap();
    let before = loaded
        .records
        .iter()
        .find(|row| row.record_id == same)
        .unwrap()
        .clone();
    let rewritten = session
        .put_record(&loaded, &same, &contents("same"))
        .unwrap();
    let after = rewritten
        .snapshot
        .records
        .iter()
        .find(|row| row.record_id == same)
        .unwrap();
    assert_ne!(
        object(&after.envelope).wrapped_content_key,
        object(&before.envelope).wrapped_content_key
    );
    assert!(!wrapped.contains(&object(&after.envelope).wrapped_content_key));
}

#[test]
fn swapped_recipient_blocks_are_rejected() {
    let dir = TestDir::new("keys-swap");
    let fixture = fixture();
    let mut store = VaultStore::create(&dir.join("vault.lvault"), &fixture.snapshot).unwrap();
    let base = store.load().unwrap();
    let find = |id: &RecordId| {
        base.records
            .iter()
            .position(|row| &row.record_id == id)
            .unwrap()
    };
    let (first, second) = (find(&fixture.first), find(&fixture.second));

    // Give the first record the second record's wrapped content key.
    let mut doctored = base.clone();
    let mut swapped = object(&base.records[first].envelope);
    swapped.wrapped_content_key = object(&base.records[second].envelope).wrapped_content_key;
    doctored.records[first].envelope = v1::encode_object(&swapped).unwrap();
    store.commit(&base, &doctored).unwrap();
    let loaded = store.load().unwrap();
    // The manifest digest catches the change before any decryption.
    assert_eq!(
        UnlockedVault::unlock(&loaded, PASSPHRASE).unwrap_err(),
        VaultError::IntegrityFailure
    );
    assert_eq!(
        fixture
            .session
            .read_record(&loaded, &fixture.first)
            .unwrap_err(),
        VaultError::Conflict
    );
}

/// Below the manifest, AES-GCM authentication itself rejects a recipient
/// block from another record of the same vault: the swapped block unwraps to
/// a valid but different content key, which fails the tag.
#[test]
fn content_authentication_rejects_another_records_key() {
    let key = SecretKey::generate().unwrap();
    let vault_id = VaultId::new([0x11; 16]).unwrap();
    let generation = std::num::NonZeroU64::new(1).unwrap();
    let ids = [
        RecordId::new([0x21; 16]).unwrap(),
        RecordId::new([0x22; 16]).unwrap(),
    ];
    let contexts = ids.map(|id| v1::record_context(&vault_id, generation, &id));
    let sealed: Vec<Vec<u8>> = contexts
        .iter()
        .map(|context| seal_object(&key, context, b"synthetic identical contents").unwrap())
        .collect();
    for (context, bytes) in contexts.iter().zip(&sealed) {
        assert_eq!(
            open_object(&key, context, bytes).unwrap().expose_secret(),
            b"synthetic identical contents"
        );
    }

    let mut swapped = object(&sealed[0]);
    swapped.wrapped_content_key = object(&sealed[1]).wrapped_content_key;
    let bytes = v1::encode_object(&swapped).unwrap();
    assert_eq!(
        open_object(&key, &contexts[0], &bytes).unwrap_err(),
        VaultError::Crypto(CryptoError::AuthenticationFailed)
    );
    // The whole second object is also bound to its own record context.
    assert_eq!(
        open_object(&key, &contexts[0], &sealed[1]).unwrap_err(),
        VaultError::Crypto(CryptoError::AuthenticationFailed)
    );
}
