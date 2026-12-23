//! Creating, selecting, unlocking, idle locking and passphrase changes.

mod common;

use common::{Fixture, NEXT, PASSPHRASE, code, invalid_field, login, secret};
use vault_app::{AutoLock, ErrorCode, FieldRef, ListQuery, LockReason, SessionPhase, Settings};

const LIMIT: u64 = 5 * 60;

#[test]
fn a_vault_is_created_unlocked_and_opens_again_with_its_passphrase() {
    let mut fixture = Fixture::empty();
    assert_eq!(fixture.service.session().phase, SessionPhase::NoVault);
    assert_eq!(code(fixture.unlock(PASSPHRASE)), ErrorCode::NothingChosen);
    let path = fixture.path("new/folder/home.lvault");
    let view = fixture
        .service
        .create_vault(&path, secret(PASSPHRASE))
        .unwrap();
    assert_eq!(view.phase, SessionPhase::Unlocked);
    let vault = view.vault.unwrap();
    assert_eq!(vault.name, "home");
    assert!(vault.location.ends_with("folder"));
    fixture.add(login("one"));

    assert!(fixture.service.lock());
    assert!(!fixture.service.lock());
    assert_eq!(fixture.service.poll(), None);
    assert_eq!(
        code(fixture.service.list(&ListQuery::default())),
        ErrorCode::Locked
    );
    assert_eq!(
        code(fixture.unlock("synthetic wrong one")),
        ErrorCode::WrongPassphrase
    );
    assert_eq!(code(fixture.unlock("")), ErrorCode::WrongPassphrase);
    assert_eq!(fixture.service.session().phase, SessionPhase::Locked);
    fixture.unlock(PASSPHRASE).unwrap();
    assert_eq!(fixture.all_titles(), ["one"]);

    // The next start offers the same vault, locked.
    fixture.restart();
    assert_eq!(fixture.service.session().phase, SessionPhase::Locked);
    fixture.unlock(PASSPHRASE).unwrap();
    assert_eq!(fixture.all_titles(), ["one"]);
}

#[test]
fn a_wrong_passphrase_does_not_end_an_open_session() {
    let fixture = Fixture::new();
    assert_eq!(
        code(fixture.unlock("synthetic wrong one")),
        ErrorCode::WrongPassphrase
    );
    assert_eq!(fixture.service.session().phase, SessionPhase::Unlocked);
}

#[test]
fn new_passphrases_have_limits() {
    let fixture = Fixture::empty();
    let create = |text: &str| {
        fixture
            .service
            .create_vault(&fixture.vault(), secret(text))
            .map(drop)
    };
    for weak in ["", "elevenchars", &"x".repeat(1025)] {
        assert_eq!(code(create(weak)), ErrorCode::WeakPassphrase);
    }
    assert!(!fixture.vault().exists());
    // Twelve characters, counted as characters and not as bytes.
    assert_eq!(code(create("ééééééééééé")), ErrorCode::WeakPassphrase);
    create("éééééééééééé").unwrap();
}

#[test]
fn creation_refuses_existing_and_reserved_names() {
    let fixture = Fixture::new();
    let create = |name: &str| {
        fixture
            .service
            .create_vault(&fixture.path(name), secret(PASSPHRASE))
    };
    assert_eq!(code(create("main.lvault")), ErrorCode::AlreadyExists);
    for name in ["x.lvault-journal", "x-wal", "x-shm"] {
        assert_eq!(invalid_field(create(name)), "destination");
    }
    // The open vault is not affected by a failure.
    assert_eq!(fixture.service.session().phase, SessionPhase::Unlocked);
}

#[test]
fn selecting_checks_the_file_and_locks_the_open_vault() {
    let fixture = Fixture::new();
    fixture.add(login("one"));
    let junk = fixture.path("junk.lvault");
    std::fs::write(&junk, vec![7; 8192]).unwrap();
    let short = fixture.path("short.lvault");
    std::fs::write(&short, b"short").unwrap();
    for path in [&junk, &short] {
        assert_eq!(
            code(fixture.service.select_vault(path)),
            ErrorCode::UnsupportedFile
        );
    }
    assert_eq!(
        code(fixture.service.select_vault(&fixture.path("none.lvault"))),
        ErrorCode::Io
    );
    assert_eq!(fixture.service.session().phase, SessionPhase::Unlocked);

    let view = fixture.service.select_vault(&fixture.vault()).unwrap();
    assert_eq!(view.phase, SessionPhase::Locked);
    fixture.unlock(PASSPHRASE).unwrap();
    assert_eq!(fixture.all_titles(), ["one"]);

    let view = fixture.service.close_vault().unwrap();
    assert_eq!(view.phase, SessionPhase::NoVault);
    assert_eq!(view.vault, None);
    assert_eq!(code(fixture.service.overview()), ErrorCode::Locked);
}

#[test]
fn a_missing_last_vault_is_offered_and_unlocks_once_it_is_back() {
    let mut fixture = Fixture::new();
    let away = fixture.path("away");
    std::fs::rename(fixture.vault(), &away).unwrap();
    fixture.restart();
    let view = fixture.service.session();
    assert_eq!(view.phase, SessionPhase::Locked);
    assert_eq!(view.vault.unwrap().name, "main");
    assert_eq!(code(fixture.unlock(PASSPHRASE)), ErrorCode::Io);
    assert_eq!(fixture.service.session().phase, SessionPhase::Locked);
    // Nothing was created at the empty place.
    assert!(!fixture.vault().exists());
    std::fs::rename(&away, fixture.vault()).unwrap();
    fixture.unlock(PASSPHRASE).unwrap();

    // The whole folder is gone, as with a removed drive.
    let folder = fixture.path("drive");
    let vault = folder.join("other.lvault");
    fixture
        .service
        .create_vault(&vault, secret(PASSPHRASE))
        .unwrap();
    std::fs::remove_dir_all(&folder).unwrap();
    fixture.restart();
    assert_eq!(code(fixture.unlock(PASSPHRASE)), ErrorCode::Io);
    // The user can leave it for another vault.
    fixture.service.select_vault(&fixture.vault()).unwrap();
    fixture.unlock(PASSPHRASE).unwrap();
}

#[test]
fn idle_time_locks_once_and_activity_restarts_it() {
    let fixture = Fixture::new();
    fixture.clock.pass(LIMIT - 1);
    assert_eq!(fixture.service.poll(), None);
    fixture.service.touch();
    fixture.clock.pass(LIMIT - 1);
    assert_eq!(fixture.service.poll(), None);
    // Using the vault is not activity by itself.
    fixture.service.list(&ListQuery::default()).unwrap();
    fixture.add(login("one"));
    fixture.clock.pass(1);
    assert_eq!(fixture.service.poll(), Some(LockReason::Idle));
    assert_eq!(fixture.service.poll(), None);
    assert_eq!(fixture.service.session().phase, SessionPhase::Locked);
    // Unlocking is.
    fixture.unlock(PASSPHRASE).unwrap();
    fixture.clock.pass(LIMIT - 1);
    assert_eq!(fixture.service.poll(), None);
}

#[test]
fn sleep_past_the_limit_locks() {
    let fixture = Fixture::new();
    fixture.clock.sleep(LIMIT - 1);
    assert_eq!(fixture.service.poll(), None);
    fixture.clock.sleep(1);
    assert_eq!(fixture.service.poll(), Some(LockReason::Sleep));
}

#[test]
fn activity_after_sleep_does_not_revive_the_session() {
    let fixture = Fixture::new();
    let id = fixture.add(login("one")).id;
    fixture.clock.sleep(LIMIT);
    fixture.service.touch();
    assert_eq!(
        code(fixture.service.reveal(&id, &FieldRef::Password)),
        ErrorCode::Locked
    );
    assert_eq!(fixture.service.poll(), Some(LockReason::Sleep));

    // The same without a touch: a request alone notices the limit.
    fixture.unlock(PASSPHRASE).unwrap();
    fixture.clock.sleep(LIMIT);
    assert_eq!(
        code(fixture.service.reveal(&id, &FieldRef::Password)),
        ErrorCode::Locked
    );
    assert_eq!(fixture.service.session().phase, SessionPhase::Locked);
    assert_eq!(fixture.service.poll(), Some(LockReason::Sleep));
}

#[test]
fn a_wall_clock_set_back_does_not_extend_the_limit() {
    let fixture = Fixture::new();
    fixture.clock.set_back(24 * 3600);
    fixture.clock.pass(LIMIT - 1);
    assert_eq!(fixture.service.poll(), None);
    fixture.clock.pass(1);
    assert_eq!(fixture.service.poll(), Some(LockReason::Idle));

    // Set back, noticed by a poll, then asleep past the limit.
    fixture.unlock(PASSPHRASE).unwrap();
    fixture.clock.pass(10);
    fixture.clock.set_back(24 * 3600);
    assert_eq!(fixture.service.poll(), None);
    fixture.clock.sleep(LIMIT);
    assert_eq!(fixture.service.poll(), Some(LockReason::Sleep));
}

#[test]
fn a_shorter_limit_applies_at_once() {
    let fixture = Fixture::new();
    fixture.clock.pass(120);
    assert_eq!(fixture.service.poll(), None);
    let settings = Settings {
        auto_lock_minutes: AutoLock(2),
        ..Settings::default()
    };
    fixture.service.set_settings(settings).unwrap();
    assert_eq!(fixture.service.poll(), Some(LockReason::Idle));
}

#[test]
fn the_session_works_after_a_passphrase_change_and_a_rotation() {
    let fixture = Fixture::new();
    let first = fixture.add(login("one"));
    let change = |current: &str, next: &str| {
        fixture
            .service
            .change_passphrase(secret(current), secret(next))
    };
    assert_eq!(code(change(PASSPHRASE, "short")), ErrorCode::WeakPassphrase);
    assert_eq!(
        code(change("synthetic wrong one", NEXT)),
        ErrorCode::WrongPassphrase
    );
    change(PASSPHRASE, NEXT).unwrap();
    fixture.add(login("two"));
    assert_eq!(
        code(fixture.service.rotate_key(secret(PASSPHRASE))),
        ErrorCode::WrongPassphrase
    );
    fixture.service.rotate_key(secret(NEXT)).unwrap();
    fixture.add(login("three"));
    let after = fixture.service.entry(&first.id).unwrap();
    // The contents are the same, so an edit begun before can still be saved.
    assert_eq!(after.revision, first.revision);

    fixture.service.lock();
    assert_eq!(code(fixture.unlock(PASSPHRASE)), ErrorCode::WrongPassphrase);
    fixture.unlock(NEXT).unwrap();
    assert_eq!(fixture.all_titles(), ["one", "three", "two"]);
}
