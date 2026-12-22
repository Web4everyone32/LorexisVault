//! Isolation of separate vaults through storage and authentication.
//!
//! Storage checks structure only, so a doctored row set commits and loads;
//! `vault-core` must then refuse it. Both vaults of each test use the same
//! synthetic passphrase, so a rejection shows that rows are bound to their
//! vault, not merely that a wrong passphrase fails.

mod common;

use std::collections::BTreeSet;
use std::thread;

use common::{PASSPHRASE, TestDir, contents, fixture};
use vault_core::{UnlockedVault, VaultError};
use vault_format::v1::VaultSnapshot;
use vault_storage::{StorageError, VaultStore};

/// Commit `doctored` over `base`, load it back, and return the unlock result.
/// The base is restored afterwards and must still unlock.
fn unlock_doctored(
    store: &mut VaultStore,
    base: &VaultSnapshot,
    doctored: &VaultSnapshot,
) -> Result<UnlockedVault, VaultError> {
    store.commit(base, doctored).unwrap();
    let loaded = store.load().unwrap();
    let result = UnlockedVault::unlock(&loaded, PASSPHRASE);
    store.commit(&loaded, base).unwrap();
    let restored = store.load().unwrap();
    UnlockedVault::unlock(&restored, PASSPHRASE)
        .unwrap()
        .verify_all(&restored)
        .unwrap();
    result
}

#[test]
fn record_rows_from_another_vault_are_rejected() {
    let dir = TestDir::new("isolation-rows");
    let a = fixture();
    let b = fixture();
    assert_ne!(a.snapshot.header.vault_id, b.snapshot.header.vault_id);
    let mut store = VaultStore::create(&dir.join("b.lvault"), &b.snapshot).unwrap();
    let base = store.load().unwrap();
    let foreign = a
        .snapshot
        .records
        .iter()
        .find(|row| row.record_id == a.first)
        .unwrap()
        .clone();

    // An extra row copied from vault A.
    let mut added = base.clone();
    added.records.push(foreign.clone());
    assert_eq!(
        unlock_doctored(&mut store, &base, &added).unwrap_err(),
        VaultError::IntegrityFailure
    );

    // A's envelope under one of B's record identifiers.
    let mut substituted = base.clone();
    let target = substituted
        .records
        .iter_mut()
        .find(|row| row.record_id == b.first)
        .unwrap();
    target.envelope = foreign.envelope.clone();
    assert_eq!(
        unlock_doctored(&mut store, &base, &substituted).unwrap_err(),
        VaultError::IntegrityFailure
    );

    // A's row, with its own identifier, in place of one of B's rows.
    let mut replaced = base.clone();
    replaced.records.retain(|row| row.record_id != b.first);
    replaced.records.push(foreign);
    assert_eq!(
        unlock_doctored(&mut store, &base, &replaced).unwrap_err(),
        VaultError::IntegrityFailure
    );

    // An unlocked session of B refuses to read from any doctored set.
    store.commit(&base, &added).unwrap();
    let loaded = store.load().unwrap();
    assert_eq!(
        b.session.read_record(&loaded, &a.first).unwrap_err(),
        VaultError::Conflict
    );
    assert_eq!(
        b.session.verify_all(&loaded).unwrap_err(),
        VaultError::Conflict
    );
}

#[test]
fn passphrase_slot_or_manifest_from_another_vault_does_not_unlock() {
    let dir = TestDir::new("isolation-slot");
    let a = fixture();
    let b = fixture();
    let mut store = VaultStore::create(&dir.join("b.lvault"), &b.snapshot).unwrap();
    let base = store.load().unwrap();

    // A's slot unwraps A's key with the shared passphrase, but B's manifest
    // is sealed under B's key and bound to B's slot.
    let mut slot = base.clone();
    slot.slot = a.snapshot.slot.clone();
    assert_eq!(
        unlock_doctored(&mut store, &base, &slot).unwrap_err(),
        VaultError::UnlockFailed
    );

    // A's slot and manifest together still fail: the manifest is bound to
    // A's vault identifier, which storage will not let a commit change.
    let mut both = slot.clone();
    both.header.sealed_manifest = a.snapshot.header.sealed_manifest.clone();
    both.records = a.snapshot.records.clone();
    assert_eq!(
        unlock_doctored(&mut store, &base, &both).unwrap_err(),
        VaultError::UnlockFailed
    );
    let mut renamed = base.clone();
    renamed.header.vault_id = a.snapshot.header.vault_id;
    assert_eq!(
        store.commit(&base, &renamed).unwrap_err(),
        StorageError::Conflict
    );
    assert_eq!(store.load().unwrap(), base);
}

#[test]
fn stores_on_different_files_do_not_interfere() {
    let dir = TestDir::new("isolation-concurrent");
    let paths = [dir.join("a.lvault"), dir.join("b.lvault")];
    const INSERTS: usize = 3;

    let ids: Vec<(vault_format::v1::VaultId, BTreeSet<_>)> = thread::scope(|scope| {
        let workers: Vec<_> = paths
            .iter()
            .enumerate()
            .map(|(index, path)| {
                scope.spawn(move || {
                    let fixture = fixture();
                    let mut store = VaultStore::create(path, &fixture.snapshot).unwrap();
                    let mut base = store.load().unwrap();
                    let mut session = fixture.session;
                    for step in 0..INSERTS {
                        let (_, staged) = session
                            .insert_record(&base, &contents(&format!("vault {index} step {step}")))
                            .unwrap();
                        store.commit(&base, &staged.snapshot).unwrap();
                        base = store.load().unwrap();
                        session = staged.session;
                    }
                    let ids: BTreeSet<_> = session.record_ids().copied().collect();
                    (*session.vault_id(), ids)
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect()
    });

    assert_ne!(ids[0].0, ids[1].0);
    assert!(ids[0].1.is_disjoint(&ids[1].1));
    for (path, (vault_id, expected)) in paths.iter().zip(&ids) {
        let loaded = VaultStore::open(path).unwrap().load().unwrap();
        assert_eq!(&loaded.header.vault_id, vault_id);
        assert_eq!(loaded.records.len(), 2 + INSERTS);
        let session = UnlockedVault::unlock(&loaded, PASSPHRASE).unwrap();
        session.verify_all(&loaded).unwrap();
        let stored: BTreeSet<_> = session.record_ids().copied().collect();
        assert_eq!(&stored, expected);
    }
}

#[test]
fn a_held_lock_on_one_vault_does_not_block_another() {
    let dir = TestDir::new("isolation-lock");
    let a_path = dir.join("a.lvault");
    let a = fixture();
    let b = fixture();
    drop(VaultStore::create(&a_path, &a.snapshot).unwrap());
    let mut store_b = VaultStore::create(&dir.join("b.lvault"), &b.snapshot).unwrap();
    let base = store_b.load().unwrap();
    let next = b.session.remove_record(&base, &b.first).unwrap().snapshot;

    let holder = rusqlite::Connection::open(&a_path).unwrap();
    holder.execute_batch("BEGIN IMMEDIATE").unwrap();
    let started = std::time::Instant::now();
    store_b.commit(&base, &next).unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(4));
    let mut store_a = VaultStore::open(&a_path).unwrap();
    let a_base = store_a.load().unwrap();
    let a_next = a.session.remove_record(&a_base, &a.first).unwrap().snapshot;
    assert_eq!(
        store_a.commit(&a_base, &a_next).unwrap_err(),
        StorageError::Busy
    );
    holder.execute_batch("ROLLBACK").unwrap();
    drop(holder);
    assert_eq!(store_b.load().unwrap().records.len(), 1);
    assert_eq!(store_a.load().unwrap(), a_base);
}
