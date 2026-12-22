//! Re-authenticating a changed snapshot with a held key, and reading every
//! record at once. All passphrases and contents are synthetic.

use vault_core::{KdfProfile, Staged, UnlockedVault, VaultError};
use vault_format::v1::{RecordRow, VaultSnapshot};

const PASSPHRASE: &[u8] = b"synthetic passphrase one";
const OTHER: &[u8] = b"synthetic passphrase two";
const PROFILE: KdfProfile = KdfProfile::V1_MINIMUM;

fn add(staged: &Staged, contents: &[u8]) -> Staged {
    let (_, next) = staged
        .session
        .insert_record(&staged.snapshot, contents)
        .unwrap();
    next
}

/// A vault with two records, and the same vault after another program added a
/// third.
fn changed_elsewhere() -> (Staged, Staged) {
    let empty = UnlockedVault::create(PASSPHRASE, PROFILE).unwrap();
    let ours = add(&add(&empty, b"synthetic alpha"), b"synthetic beta");
    let theirs = add(&ours, b"synthetic gamma");
    (ours, theirs)
}

fn contents(session: &UnlockedVault, snapshot: &VaultSnapshot) -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = session
        .read_all(snapshot)
        .unwrap()
        .iter()
        .map(|(_, contents)| contents.expose_secret().to_vec())
        .collect();
    all.sort();
    all
}

#[test]
fn reopens_rows_written_by_another_holder_of_the_key() {
    let (ours, theirs) = changed_elsewhere();
    assert_eq!(
        ours.session.read_all(&theirs.snapshot).unwrap_err(),
        VaultError::Conflict
    );
    let reopened = ours.session.reopen(&theirs.snapshot).unwrap();
    assert_eq!(
        contents(&reopened, &theirs.snapshot),
        [
            b"synthetic alpha".to_vec(),
            b"synthetic beta".to_vec(),
            b"synthetic gamma".to_vec()
        ]
    );
    // The reopened state can write, and its writes unlock normally.
    let next = add(
        &Staged {
            snapshot: theirs.snapshot.clone(),
            session: reopened,
        },
        b"synthetic delta",
    );
    let fresh = UnlockedVault::unlock(&next.snapshot, PASSPHRASE).unwrap();
    assert_eq!(contents(&fresh, &next.snapshot).len(), 4);
}

#[test]
fn row_order_does_not_matter_but_every_row_does() {
    let (ours, theirs) = changed_elsewhere();
    let mut reordered = theirs.snapshot.clone();
    reordered.records.reverse();
    ours.session.reopen(&reordered).unwrap();

    let mut altered = theirs.snapshot.clone();
    let last = altered.records[0].envelope.len() - 1;
    altered.records[0].envelope[last] ^= 1;

    let mut removed = theirs.snapshot.clone();
    removed.records.pop();

    let mut extra = theirs.snapshot.clone();
    let foreign = add(&theirs, b"synthetic extra");
    let row: RecordRow = foreign
        .snapshot
        .records
        .iter()
        .find(|row| {
            theirs
                .snapshot
                .records
                .iter()
                .all(|known| known.record_id != row.record_id)
        })
        .unwrap()
        .clone();
    extra.records.push(row);

    let mut swapped = theirs.snapshot.clone();
    let first = swapped.records[0].envelope.clone();
    swapped.records[0].envelope = std::mem::replace(&mut swapped.records[1].envelope, first);

    for (name, snapshot) in [
        ("altered", altered),
        ("removed", removed),
        ("extra", extra),
        ("swapped", swapped),
    ] {
        assert!(
            matches!(
                ours.session.reopen(&snapshot).unwrap_err(),
                VaultError::IntegrityFailure | VaultError::Format(_)
            ),
            "{name}"
        );
    }
}

#[test]
fn an_altered_manifest_does_not_reopen() {
    let (ours, theirs) = changed_elsewhere();
    let mut snapshot = theirs.snapshot.clone();
    // Another authentic manifest of the same key does not match these rows.
    snapshot
        .header
        .sealed_manifest
        .clone_from(&ours.snapshot.header.sealed_manifest);
    assert_eq!(
        ours.session.reopen(&snapshot).unwrap_err(),
        VaultError::IntegrityFailure
    );
    let middle = theirs.snapshot.header.sealed_manifest.len() / 2;
    snapshot
        .header
        .sealed_manifest
        .clone_from(&theirs.snapshot.header.sealed_manifest);
    snapshot.header.sealed_manifest[middle] ^= 1;
    assert_eq!(
        ours.session.reopen(&snapshot).unwrap_err(),
        VaultError::UnlockFailed
    );
}

#[test]
fn another_vault_or_generation_is_a_conflict() {
    let (ours, _) = changed_elsewhere();
    let foreign = UnlockedVault::create(PASSPHRASE, PROFILE).unwrap();
    assert_eq!(
        ours.session.reopen(&foreign.snapshot).unwrap_err(),
        VaultError::Conflict
    );
    let rotated = ours.session.rotate(&ours.snapshot, PASSPHRASE).unwrap();
    assert_eq!(
        ours.session.reopen(&rotated.snapshot).unwrap_err(),
        VaultError::Conflict
    );
    // Relabelling the generation does not help.
    let mut relabelled = rotated.snapshot.clone();
    relabelled.header.active_generation = ours.snapshot.header.active_generation;
    for row in &mut relabelled.records {
        row.generation = ours.snapshot.header.active_generation;
    }
    relabelled.slot = ours.snapshot.slot.clone();
    assert_eq!(
        ours.session.reopen(&relabelled).unwrap_err(),
        VaultError::UnlockFailed
    );
}

#[test]
fn a_passphrase_changed_elsewhere_is_a_conflict() {
    let (ours, _) = changed_elsewhere();
    let changed = ours
        .session
        .change_passphrase(&ours.snapshot, PASSPHRASE, OTHER, PROFILE)
        .unwrap();
    assert_eq!(
        ours.session.reopen(&changed.snapshot).unwrap_err(),
        VaultError::Conflict
    );
    // The new manifest is bound to the new slot, so it does not authenticate
    // under the old one either.
    let mut old_slot = changed.snapshot.clone();
    old_slot.slot = ours.snapshot.slot.clone();
    assert_eq!(
        ours.session.reopen(&old_slot).unwrap_err(),
        VaultError::UnlockFailed
    );
}

#[test]
fn an_older_snapshot_of_the_same_key_and_slot_reopens() {
    let (ours, theirs) = changed_elsewhere();
    let reopened = theirs.session.reopen(&ours.snapshot).unwrap();
    assert_eq!(contents(&reopened, &ours.snapshot).len(), 2);
}

#[test]
fn read_all_matches_read_record() {
    let (_, vault) = changed_elsewhere();
    let all = vault.session.read_all(&vault.snapshot).unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all.len(), vault.session.record_ids().count());
    for (id, contents) in &all {
        assert_eq!(
            contents.expose_secret(),
            vault
                .session
                .read_record(&vault.snapshot, id)
                .unwrap()
                .expose_secret()
        );
    }
}

#[test]
fn read_all_and_read_record_fail_alike_on_a_bad_record() {
    let (_, vault) = changed_elsewhere();
    let mut snapshot = vault.snapshot.clone();
    let id = snapshot.records[1].record_id;
    let last = snapshot.records[1].envelope.len() - 1;
    snapshot.records[1].envelope[last] ^= 1;
    let error = vault.session.read_all(&snapshot).unwrap_err();
    assert_eq!(
        error,
        vault.session.read_record(&snapshot, &id).unwrap_err()
    );
    assert_eq!(error, VaultError::Conflict);
}
