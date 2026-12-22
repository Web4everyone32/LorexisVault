//! Changes to the vault file by another program while a session is open.

mod common;

use common::{Fixture, NEXT, PASSPHRASE, code, edit, login};
use vault_app::{ErrorCode, LockReason, SessionPhase};
use vault_core::{KdfProfile, UnlockedVault};
use vault_storage::VaultStore;

#[test]
fn an_external_change_is_a_conflict_and_is_reloaded() {
    let fixture = Fixture::new();
    let one = fixture.add(login("one"));
    fixture.add_elsewhere("theirs");
    let mut draft = edit(&one);
    draft.title = "ours".to_owned();
    assert_eq!(
        code(fixture.service.save(draft.clone())),
        ErrorCode::Conflict
    );
    // The session continues on the reloaded rows; the edit was not applied.
    assert_eq!(fixture.service.session().phase, SessionPhase::Unlocked);
    assert_eq!(fixture.all_titles(), ["one", "theirs"]);
    // The entry itself did not change, so the user can repeat the edit.
    fixture.service.save(draft).unwrap();
    assert_eq!(fixture.all_titles(), ["ours", "theirs"]);
    fixture.service.lock();
    fixture.unlock(PASSPHRASE).unwrap();
    assert_eq!(fixture.all_titles(), ["ours", "theirs"]);
}

#[test]
fn an_entry_changed_elsewhere_makes_the_old_revision_stale() {
    let fixture = Fixture::new();
    let one = fixture.add(login("one"));
    fixture.elsewhere(|vault, snapshot| {
        let id = *vault.record_ids().next().unwrap();
        let mut entry = vault_core::Entry::new("theirs", common::START).unwrap();
        entry.set_username("synthetic-other").unwrap();
        vault
            .put_record(snapshot, &id, &entry.encode().unwrap())
            .unwrap()
    });
    for _ in 0..2 {
        // First the file, then the revision, is out of date.
        assert_eq!(code(fixture.service.save(edit(&one))), ErrorCode::Conflict);
    }
    assert_eq!(fixture.all_titles(), ["theirs"]);
}

#[test]
fn a_passphrase_changed_elsewhere_locks() {
    let fixture = Fixture::new();
    fixture.elsewhere(|vault, snapshot| {
        vault
            .change_passphrase(
                snapshot,
                PASSPHRASE.as_bytes(),
                NEXT.as_bytes(),
                KdfProfile::V1_MINIMUM,
            )
            .unwrap()
    });
    assert_eq!(
        code(fixture.service.save(login("ours"))),
        ErrorCode::Conflict
    );
    assert_eq!(fixture.service.session().phase, SessionPhase::Locked);
    // Reported once, so that the window can clear the clipboard.
    assert_eq!(fixture.service.poll(), Some(LockReason::Changed));
    assert_eq!(fixture.service.poll(), None);
    assert_eq!(code(fixture.unlock(PASSPHRASE)), ErrorCode::WrongPassphrase);
    fixture.unlock(NEXT).unwrap();
    assert!(fixture.all_titles().is_empty());
}

#[test]
fn a_key_rotated_elsewhere_locks() {
    let fixture = Fixture::new();
    fixture.elsewhere(|vault, snapshot| vault.rotate(snapshot, PASSPHRASE.as_bytes()).unwrap());
    assert_eq!(
        code(fixture.service.save(login("ours"))),
        ErrorCode::Conflict
    );
    assert_eq!(fixture.service.session().phase, SessionPhase::Locked);
    assert_eq!(fixture.service.poll(), Some(LockReason::Changed));
    assert_eq!(fixture.service.poll(), None);
}

#[test]
fn a_replaced_file_is_not_overwritten() {
    let fixture = Fixture::new();
    std::fs::remove_file(fixture.vault()).unwrap();
    let other = UnlockedVault::create(PASSPHRASE.as_bytes(), KdfProfile::V1_MINIMUM).unwrap();
    drop(VaultStore::create(&fixture.vault(), &other.snapshot).unwrap());
    assert_eq!(
        code(fixture.service.save(login("ours"))),
        ErrorCode::Conflict
    );
    assert_eq!(fixture.service.session().phase, SessionPhase::Locked);
    assert_eq!(fixture.service.poll(), Some(LockReason::Changed));
    assert_eq!(fixture.service.poll(), None);
    fixture.unlock(PASSPHRASE).unwrap();
    assert!(fixture.all_titles().is_empty());
}

#[test]
fn a_missing_file_is_an_io_error() {
    let fixture = Fixture::new();
    std::fs::remove_file(fixture.vault()).unwrap();
    assert_eq!(code(fixture.service.save(login("ours"))), ErrorCode::Io);
}
