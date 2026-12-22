//! Backup, recovery export, check and restore.

mod common;

use common::{
    Fixture, NEXT, PASSPHRASE, PASSWORD, RECOVERY, code, invalid_field, login, note, secret,
};
use vault_app::{ErrorCode, FieldRef, SessionPhase};

const WRONG: &str = "synthetic wrong phrase";

fn files(fixture: &Fixture) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(&fixture.dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn a_backup_opens_with_the_same_passphrase_and_contents() {
    let fixture = Fixture::new();
    let one = fixture.add(login("one"));
    fixture.add(note("two"));
    let copy = fixture.path("copy.lvault");
    let info = fixture.service.back_up(&copy, secret(PASSPHRASE)).unwrap();
    assert_eq!((info.records, info.file.name.as_str()), (2, "copy"));
    // The session continues and later changes stay out of the copy.
    fixture.add(login("three"));

    let view = fixture.service.select_vault(&copy).unwrap();
    assert_eq!(view.phase, SessionPhase::Locked);
    fixture.unlock(PASSPHRASE).unwrap();
    assert_eq!(fixture.all_titles(), ["one", "two"]);
    assert_eq!(fixture.reveal(&one.id, FieldRef::Password), PASSWORD);
}

#[test]
fn a_backup_needs_the_right_passphrase_and_a_new_file() {
    let fixture = Fixture::new();
    let before = files(&fixture);
    let back_up = |name: &str, passphrase: &str| {
        fixture
            .service
            .back_up(&fixture.path(name), secret(passphrase))
    };
    assert_eq!(
        code(back_up("copy.lvault", WRONG)),
        ErrorCode::WrongPassphrase
    );
    assert_eq!(
        code(back_up("main.lvault", PASSPHRASE)),
        ErrorCode::AlreadyExists
    );
    assert_eq!(
        invalid_field(back_up("copy-wal", PASSPHRASE)),
        "destination"
    );
    assert_eq!(code(back_up("none/copy.lvault", PASSPHRASE)), ErrorCode::Io);
    assert_eq!(files(&fixture), before);
    fixture.service.lock();
    assert_eq!(code(back_up("copy.lvault", PASSPHRASE)), ErrorCode::Locked);
}

#[test]
fn a_recovery_package_restores_equal_contents() {
    let fixture = Fixture::new();
    let mut draft = login("one");
    draft.tags = vec!["alpha".to_owned()];
    let one = fixture.add(draft);
    fixture.add(note("two"));
    fixture.service.trash(&one.id).unwrap();
    let one = fixture.service.untrash(&one.id).unwrap();
    let package = fixture.path("main.age");
    let info = fixture
        .service
        .export_recovery(&package, secret(PASSPHRASE), secret(RECOVERY))
        .unwrap();
    assert_eq!((info.records, info.file.name.as_str()), (2, "main"));
    // Checking and restoring need no session.
    fixture.service.close_vault().unwrap();
    let info = fixture
        .service
        .verify_recovery(&package, secret(RECOVERY), secret(PASSPHRASE))
        .unwrap();
    assert_eq!(info.records, 2);

    let restored = fixture.path("restored.lvault");
    let info = fixture
        .service
        .restore_recovery(&package, secret(RECOVERY), secret(PASSPHRASE), &restored)
        .unwrap();
    assert_eq!((info.records, info.file.name.as_str()), (2, "restored"));
    let view = fixture.service.session();
    assert_eq!(view.phase, SessionPhase::Locked);
    assert_eq!(view.vault.unwrap().name, "restored");
    fixture.unlock(PASSPHRASE).unwrap();
    assert_eq!(fixture.all_titles(), ["one", "two"]);
    let list = fixture
        .service
        .list(&vault_app::ListQuery::default())
        .unwrap();
    let mut copy = fixture.service.entry(&list.entries[0].id).unwrap();
    assert_eq!(fixture.reveal(&copy.id, FieldRef::Password), PASSWORD);
    // Restore gives records new identifiers and new ciphertext.
    assert!(copy.id != one.id && copy.revision != one.revision);
    copy.id.clone_from(&one.id);
    copy.revision.clone_from(&one.revision);
    assert_eq!(copy, one);
}

#[test]
fn each_wrong_passphrase_is_named_and_leaves_no_file() {
    let fixture = Fixture::new();
    let package = fixture.path("main.age");
    let export = |passphrase: &str, recovery: &str| {
        fixture
            .service
            .export_recovery(&package, secret(passphrase), secret(recovery))
    };
    let before = files(&fixture);
    assert_eq!(code(export(WRONG, RECOVERY)), ErrorCode::WrongPassphrase);
    assert_eq!(code(export(PASSPHRASE, "short")), ErrorCode::WeakPassphrase);
    assert_eq!(files(&fixture), before);
    export(PASSPHRASE, RECOVERY).unwrap();
    assert_eq!(code(export(PASSPHRASE, RECOVERY)), ErrorCode::AlreadyExists);

    let before = files(&fixture);
    let verify = |recovery: &str, passphrase: &str| {
        fixture
            .service
            .verify_recovery(&package, secret(recovery), secret(passphrase))
    };
    assert_eq!(
        code(verify(WRONG, PASSPHRASE)),
        ErrorCode::WrongRecoveryPassphrase
    );
    assert_eq!(code(verify(RECOVERY, WRONG)), ErrorCode::WrongPassphrase);
    let restore = |recovery: &str, passphrase: &str, name: &str| {
        fixture.service.restore_recovery(
            &package,
            secret(recovery),
            secret(passphrase),
            &fixture.path(name),
        )
    };
    assert_eq!(
        code(restore(WRONG, PASSPHRASE, "r.lvault")),
        ErrorCode::WrongRecoveryPassphrase
    );
    assert_eq!(
        code(restore(RECOVERY, NEXT, "r.lvault")),
        ErrorCode::WrongPassphrase
    );
    assert_eq!(
        code(restore(RECOVERY, PASSPHRASE, "main.lvault")),
        ErrorCode::AlreadyExists
    );
    assert_eq!(files(&fixture), before);
    // The open vault was not affected.
    assert_eq!(fixture.service.session().phase, SessionPhase::Unlocked);

    assert_eq!(
        code(fixture.service.verify_recovery(
            &fixture.vault(),
            secret(RECOVERY),
            secret(PASSPHRASE)
        )),
        ErrorCode::UnsupportedFile
    );
    fixture.service.lock();
    assert_eq!(code(export(PASSPHRASE, RECOVERY)), ErrorCode::Locked);
}
