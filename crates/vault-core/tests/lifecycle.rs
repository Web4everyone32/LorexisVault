//! Authenticated unlock, tamper rejection, and key lifecycle transitions.
//! All passphrases and contents are synthetic.

use vault_core::{KdfProfile, Staged, UnlockedVault, VaultError};
use vault_format::FormatError;
use vault_format::v1::{RecordId, VaultSnapshot};

const PASSPHRASE: &[u8] = b"synthetic passphrase one";
const OTHER: &[u8] = b"synthetic passphrase two";
const PROFILE: KdfProfile = KdfProfile::V1_MINIMUM;

/// A committed vault with two records, and their identifiers.
fn vault_with_records() -> (VaultSnapshot, RecordId, RecordId) {
    let Staged { snapshot, session } = UnlockedVault::create(PASSPHRASE, PROFILE).unwrap();
    let (first, staged) = session
        .insert_record(&snapshot, b"synthetic alpha")
        .unwrap();
    let (second, staged) = staged
        .session
        .insert_record(&staged.snapshot, b"synthetic beta")
        .unwrap();
    (staged.snapshot, first, second)
}

fn unlock_error(snapshot: &VaultSnapshot, passphrase: &[u8]) -> VaultError {
    UnlockedVault::unlock(snapshot, passphrase).unwrap_err()
}

#[test]
fn create_unlock_read_and_lock() {
    let (snapshot, first, second) = vault_with_records();
    let session = UnlockedVault::unlock(&snapshot, PASSPHRASE).unwrap();
    assert_eq!(session.generation().get(), 1);
    assert_eq!(session.record_ids().count(), 2);
    assert_eq!(
        session
            .read_record(&snapshot, &first)
            .unwrap()
            .expose_secret(),
        b"synthetic alpha"
    );
    assert_eq!(
        session
            .read_record(&snapshot, &second)
            .unwrap()
            .expose_secret(),
        b"synthetic beta"
    );
    session.verify_all(&snapshot).unwrap();
    let missing = RecordId::new([0xee; 16]).unwrap();
    assert_eq!(
        session.read_record(&snapshot, &missing).unwrap_err(),
        VaultError::RecordNotFound
    );
    session.lock();
}

#[test]
fn secrets_are_redacted_from_debug_output() {
    let (snapshot, first, _) = vault_with_records();
    let session = UnlockedVault::unlock(&snapshot, PASSPHRASE).unwrap();
    let record = session.read_record(&snapshot, &first).unwrap();
    assert_eq!(format!("{record:?}"), "RecordContents([redacted])");
    let debug = format!("{session:?}");
    assert!(
        !debug.contains("key:") && !debug.contains("synthetic"),
        "{debug}"
    );
}

#[test]
fn passphrase_length_is_bounded() {
    assert_eq!(
        UnlockedVault::create(b"", PROFILE).unwrap_err(),
        VaultError::InvalidPassphrase
    );
    assert_eq!(
        UnlockedVault::create(&[b'a'; 1025], PROFILE).unwrap_err(),
        VaultError::InvalidPassphrase
    );
    assert_eq!(
        UnlockedVault::create(b"synthetic \xff", PROFILE).unwrap_err(),
        VaultError::InvalidPassphrase
    );
    let (snapshot, _, _) = vault_with_records();
    assert_eq!(unlock_error(&snapshot, b""), VaultError::InvalidPassphrase);
    assert_eq!(
        unlock_error(&snapshot, b"synthetic \xc3"),
        VaultError::InvalidPassphrase
    );
}

#[test]
fn creation_rejects_profiles_outside_v1() {
    let weak = KdfProfile {
        memory_kib: 32_768,
        ..PROFILE
    };
    assert_eq!(
        UnlockedVault::create(PASSPHRASE, weak).unwrap_err(),
        VaultError::Format(FormatError::InvalidParameters)
    );
}

#[test]
fn wrong_credentials_and_altered_slot_or_manifest_are_indistinguishable() {
    let (snapshot, _, _) = vault_with_records();
    assert_eq!(unlock_error(&snapshot, OTHER), VaultError::UnlockFailed);

    let mut salt = snapshot.clone();
    salt.slot.salt[0] ^= 1;
    let mut wrapped = snapshot.clone();
    wrapped.slot.wrapped_key[7] ^= 1;
    let mut passes = snapshot.clone();
    passes.slot.passes = 2;
    let mut manifest = snapshot.clone();
    let last = manifest.header.sealed_manifest.len() - 50;
    manifest.header.sealed_manifest[last] ^= 1;
    let mut manifest_key = snapshot.clone();
    let end = manifest_key.header.sealed_manifest.len() - 1;
    manifest_key.header.sealed_manifest[end] ^= 1;
    let mut vault_id = snapshot.clone();
    vault_id.header.vault_id = vault_format::v1::VaultId::new([0x42; 16]).unwrap();
    for (name, altered) in [
        ("salt", salt),
        ("wrapped key", wrapped),
        ("passes", passes),
        ("manifest ciphertext", manifest),
        ("manifest wrapped key", manifest_key),
        ("vault id", vault_id),
    ] {
        assert_eq!(
            unlock_error(&altered, PASSPHRASE),
            VaultError::UnlockFailed,
            "{name}"
        );
    }
}

#[test]
fn structural_errors_are_reported_before_derivation() {
    let (snapshot, _, _) = vault_with_records();
    let mut memory = snapshot.clone();
    memory.slot.memory_kib = 1 << 30;
    assert_eq!(
        unlock_error(&memory, PASSPHRASE),
        VaultError::Format(FormatError::InvalidParameters)
    );
    let mut tag = snapshot.clone();
    tag.header.sealed_manifest[1] = 0x61;
    assert_eq!(
        unlock_error(&tag, PASSPHRASE),
        VaultError::Format(FormatError::UnsupportedVersion)
    );
    let mut truncated = snapshot.clone();
    truncated.header.sealed_manifest.truncate(30);
    assert!(matches!(
        unlock_error(&truncated, PASSPHRASE),
        VaultError::Format(_)
    ));
    let mut generation = snapshot.clone();
    generation.records[0].generation = generation.records[0].generation.checked_add(1).unwrap();
    assert_eq!(
        unlock_error(&generation, PASSPHRASE),
        VaultError::Format(FormatError::InvalidSnapshot)
    );
    let mut duplicate = snapshot.clone();
    duplicate.records.push(duplicate.records[0].clone());
    assert_eq!(
        unlock_error(&duplicate, PASSPHRASE),
        VaultError::Format(FormatError::InvalidSnapshot)
    );
}

#[test]
fn manifest_completeness_and_row_substitution_are_rejected() {
    let (snapshot, _, _) = vault_with_records();

    let mut missing = snapshot.clone();
    missing.records.pop();
    let mut swapped = snapshot.clone();
    let envelope = swapped.records[0].envelope.clone();
    swapped.records[0].envelope = swapped.records[1].envelope.clone();
    swapped.records[1].envelope = envelope;
    let mut altered = snapshot.clone();
    altered.records[0].envelope[40] ^= 1;
    let mut renamed = snapshot.clone();
    renamed.records[0].record_id = RecordId::new([0x77; 16]).unwrap();

    let (foreign, _, _) = vault_with_records();
    let mut extra = snapshot.clone();
    let mut foreign_row = foreign.records[0].clone();
    foreign_row.record_id = RecordId::new([0x55; 16]).unwrap();
    extra.records.push(foreign_row);
    let mut cross_vault = snapshot.clone();
    cross_vault.records[0].envelope = foreign.records[0].envelope.clone();

    for (name, tampered) in [
        ("missing row", missing),
        ("swapped envelopes", swapped),
        ("altered envelope", altered),
        ("renamed row", renamed),
        ("extra row", extra),
        ("cross-vault envelope", cross_vault),
    ] {
        assert_eq!(
            unlock_error(&tampered, PASSPHRASE),
            VaultError::IntegrityFailure,
            "{name}"
        );
    }

    // Row order in storage is irrelevant.
    let mut reordered = snapshot.clone();
    reordered.records.reverse();
    UnlockedVault::unlock(&reordered, PASSPHRASE).unwrap();
}

#[test]
fn single_record_rollback_is_rejected_but_whole_snapshot_replay_is_not() {
    let (before, first, _) = vault_with_records();
    let session = UnlockedVault::unlock(&before, PASSPHRASE).unwrap();
    let after = session
        .put_record(&before, &first, b"synthetic alpha revised")
        .unwrap()
        .snapshot;
    let old_row = before
        .records
        .iter()
        .find(|row| row.record_id == first)
        .unwrap();
    let mut rolled_back = after.clone();
    for row in &mut rolled_back.records {
        if row.record_id == first {
            *row = old_row.clone();
        }
    }
    assert_eq!(
        unlock_error(&rolled_back, PASSPHRASE),
        VaultError::IntegrityFailure
    );
    // A complete older snapshot still authenticates. Standalone v1 does not
    // assert freshness; see the vault format specification.
    UnlockedVault::unlock(&before, PASSPHRASE).unwrap();
}

#[test]
fn record_updates_use_fresh_content_keys() {
    let (snapshot, first, _) = vault_with_records();
    let session = UnlockedVault::unlock(&snapshot, PASSPHRASE).unwrap();
    let a = session.put_record(&snapshot, &first, b"same").unwrap();
    let b = session.put_record(&snapshot, &first, b"same").unwrap();
    let row = |staged: &Staged| {
        staged
            .snapshot
            .records
            .iter()
            .find(|row| row.record_id == first)
            .unwrap()
            .envelope
            .clone()
    };
    assert_ne!(row(&a), row(&b));
    assert_ne!(
        a.snapshot.header.sealed_manifest,
        b.snapshot.header.sealed_manifest
    );
    let reopened = UnlockedVault::unlock(&b.snapshot, PASSPHRASE).unwrap();
    assert_eq!(
        reopened
            .read_record(&b.snapshot, &first)
            .unwrap()
            .expose_secret(),
        b"same"
    );
}

#[test]
fn remove_record_updates_the_manifest() {
    let (snapshot, first, second) = vault_with_records();
    let session = UnlockedVault::unlock(&snapshot, PASSPHRASE).unwrap();
    let Staged {
        snapshot: removed,
        session,
    } = session.remove_record(&snapshot, &first).unwrap();
    assert_eq!(session.record_ids().collect::<Vec<_>>(), [&second]);
    assert_eq!(
        session
            .put_record(&removed, &first, b"caller-chosen id")
            .unwrap_err(),
        VaultError::RecordNotFound
    );
    assert_eq!(
        session.remove_record(&removed, &first).unwrap_err(),
        VaultError::RecordNotFound
    );
    let reopened = UnlockedVault::unlock(&removed, PASSPHRASE).unwrap();
    assert_eq!(reopened.record_ids().count(), 1);
}

#[test]
fn operations_require_the_authenticated_snapshot() {
    let (snapshot, first, _) = vault_with_records();
    let session = UnlockedVault::unlock(&snapshot, PASSPHRASE).unwrap();
    let newer = session
        .put_record(&snapshot, &first, b"newer")
        .unwrap()
        .snapshot;
    assert_eq!(
        session.read_record(&newer, &first).unwrap_err(),
        VaultError::Conflict
    );
    assert_eq!(
        session
            .put_record(&newer, &first, b"lost update")
            .unwrap_err(),
        VaultError::Conflict
    );
    assert_eq!(
        session.rotate(&newer, PASSPHRASE).unwrap_err(),
        VaultError::Conflict
    );
    let mut altered = snapshot.clone();
    altered.records[0].envelope[40] ^= 1;
    assert_eq!(
        session.verify_all(&altered).unwrap_err(),
        VaultError::Conflict
    );
}

#[test]
fn passphrase_change_replaces_slot_and_manifest_only() {
    let (snapshot, first, _) = vault_with_records();
    let session = UnlockedVault::unlock(&snapshot, PASSPHRASE).unwrap();
    assert_eq!(
        session
            .change_passphrase(&snapshot, OTHER, OTHER, PROFILE)
            .unwrap_err(),
        VaultError::UnlockFailed
    );
    assert_eq!(
        session
            .change_passphrase(&snapshot, PASSPHRASE, b"", PROFILE)
            .unwrap_err(),
        VaultError::InvalidPassphrase
    );
    let changed = session
        .change_passphrase(&snapshot, PASSPHRASE, OTHER, PROFILE)
        .unwrap()
        .snapshot;
    assert_eq!(changed.records, snapshot.records);
    assert_eq!(changed.header.vault_id, snapshot.header.vault_id);
    assert_eq!(
        changed.header.active_generation,
        snapshot.header.active_generation
    );
    assert_ne!(changed.slot.salt, snapshot.slot.salt);
    assert_ne!(
        changed.header.sealed_manifest,
        snapshot.header.sealed_manifest
    );
    assert_eq!(unlock_error(&changed, PASSPHRASE), VaultError::UnlockFailed);
    let reopened = UnlockedVault::unlock(&changed, OTHER).unwrap();
    assert_eq!(
        reopened
            .read_record(&changed, &first)
            .unwrap()
            .expose_secret(),
        b"synthetic alpha"
    );
    // The uncommitted original remains usable with its own passphrase.
    UnlockedVault::unlock(&snapshot, PASSPHRASE).unwrap();

    // A new slot committed without its manifest fails to unlock.
    let mut partial = snapshot.clone();
    partial.slot = changed.slot.clone();
    assert_eq!(unlock_error(&partial, OTHER), VaultError::UnlockFailed);
}

#[test]
fn rotation_reencrypts_every_record_at_the_successor_generation() {
    let (snapshot, first, second) = vault_with_records();
    let session = UnlockedVault::unlock(&snapshot, PASSPHRASE).unwrap();
    assert_eq!(
        session.rotate(&snapshot, OTHER).unwrap_err(),
        VaultError::UnlockFailed
    );
    let Staged {
        snapshot: rotated,
        session: next,
    } = session.rotate(&snapshot, PASSPHRASE).unwrap();
    assert_eq!(next.generation().get(), 2);
    assert_eq!(rotated.header.active_generation.get(), 2);
    assert_eq!(rotated.slot.salt, snapshot.slot.salt);
    assert_ne!(rotated.slot.wrapped_key, snapshot.slot.wrapped_key);
    for row in &rotated.records {
        assert_eq!(row.generation.get(), 2);
        assert!(
            snapshot
                .records
                .iter()
                .all(|old| old.envelope != row.envelope)
        );
    }
    let reopened = UnlockedVault::unlock(&rotated, PASSPHRASE).unwrap();
    assert_eq!(
        reopened
            .read_record(&rotated, &first)
            .unwrap()
            .expose_secret(),
        b"synthetic alpha"
    );
    assert_eq!(
        reopened
            .read_record(&rotated, &second)
            .unwrap()
            .expose_secret(),
        b"synthetic beta"
    );

    // Mixing generation-1 records into the rotated snapshot fails.
    let mut mixed = rotated.clone();
    mixed.records[0] = snapshot.records[0].clone();
    assert!(UnlockedVault::unlock(&mixed, PASSPHRASE).is_err());
    // The original stays usable until the caller commits the rotation.
    UnlockedVault::unlock(&snapshot, PASSPHRASE).unwrap();
}

#[test]
fn rotation_fails_closed_on_an_unauthenticated_record() {
    let (snapshot, _, _) = vault_with_records();
    let session = UnlockedVault::unlock(&snapshot, PASSPHRASE).unwrap();
    // A valid-looking snapshot change is rejected before any re-encryption.
    let mut tampered = snapshot.clone();
    tampered.records[1].envelope[45] ^= 1;
    assert_eq!(
        session.rotate(&tampered, PASSPHRASE).unwrap_err(),
        VaultError::Conflict
    );
    session.verify_all(&snapshot).unwrap();
}

#[test]
fn rekey_creates_an_independent_vault_with_the_same_records() {
    let (snapshot, first, second) = vault_with_records();
    let session = UnlockedVault::unlock(&snapshot, PASSPHRASE).unwrap();
    assert_eq!(
        session
            .rekey_into_new_vault(&snapshot, OTHER, PROFILE)
            .unwrap_err(),
        VaultError::UnlockFailed
    );
    let Staged {
        snapshot: fresh,
        session: next,
    } = session
        .rekey_into_new_vault(&snapshot, PASSPHRASE, PROFILE)
        .unwrap();
    assert_ne!(fresh.header.vault_id, snapshot.header.vault_id);
    assert_eq!(fresh.header.active_generation.get(), 1);
    assert_ne!(fresh.slot.salt, snapshot.slot.salt);
    assert_eq!(next.record_ids().count(), 2);
    // The new vault shares no record identifier with the source.
    for row in &fresh.records {
        assert!(row.record_id != first && row.record_id != second);
    }
    assert_ne!(fresh.records[0].record_id, fresh.records[1].record_id);
    // Row i of the new vault holds the contents of source row i.
    let reopened = UnlockedVault::unlock(&fresh, PASSPHRASE).unwrap();
    reopened.verify_all(&fresh).unwrap();
    let source = UnlockedVault::unlock(&snapshot, PASSPHRASE).unwrap();
    for (old, new) in snapshot.records.iter().zip(&fresh.records) {
        assert_eq!(
            reopened
                .read_record(&fresh, &new.record_id)
                .unwrap()
                .expose_secret(),
            source
                .read_record(&snapshot, &old.record_id)
                .unwrap()
                .expose_secret()
        );
    }
    let mut contents: Vec<Vec<u8>> = fresh
        .records
        .iter()
        .map(|row| {
            reopened
                .read_record(&fresh, &row.record_id)
                .unwrap()
                .expose_secret()
                .to_vec()
        })
        .collect();
    contents.sort();
    assert_eq!(
        contents,
        [b"synthetic alpha".to_vec(), b"synthetic beta".to_vec()]
    );
    // Source identifiers are unknown in the new vault.
    assert_eq!(
        reopened.read_record(&fresh, &first).map(drop),
        Err(VaultError::RecordNotFound)
    );
    // Records from the source vault do not authenticate in the new one, even
    // under the identifier the new vault expects.
    let mut mixed = fresh.clone();
    mixed.records[0].envelope = snapshot.records[0].envelope.clone();
    assert_eq!(
        unlock_error(&mixed, PASSPHRASE),
        VaultError::IntegrityFailure
    );
}

#[test]
fn agent_state_keys_follow_the_vault_and_its_generation() {
    let passphrase = b"synthetic agent key passphrase";
    let bytes = |vault: &UnlockedVault| *vault.agent_state_key().unwrap().expose_secret();
    let staged = UnlockedVault::create(passphrase, KdfProfile::V1_MINIMUM).unwrap();
    let key = bytes(&staged.session);

    // The same for every unlock, whatever else changes in the vault.
    let (_, changed) = staged
        .session
        .insert_record(&staged.snapshot, b"synthetic")
        .unwrap();
    let unlocked = UnlockedVault::unlock(&changed.snapshot, passphrase).unwrap();
    assert_eq!(bytes(&unlocked), key);

    // Another after rotation and for another vault.
    let rotated = staged.session.rotate(&staged.snapshot, passphrase).unwrap();
    assert_ne!(bytes(&rotated.session), key);
    let other = UnlockedVault::create(passphrase, KdfProfile::V1_MINIMUM).unwrap();
    assert_ne!(bytes(&other.session), key);

    // It does not open the vault's own objects.
    let header = &staged.snapshot.header;
    let context = vault_format::v1::manifest_context(
        &header.vault_id,
        header.active_generation,
        &staged.snapshot.slot,
    );
    let derived = staged.session.agent_state_key().unwrap();
    assert!(vault_core::open_object(&derived, &context, &header.sealed_manifest).is_err());
}
