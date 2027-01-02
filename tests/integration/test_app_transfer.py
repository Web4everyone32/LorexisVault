"""Backup, recovery export, check and restore."""

from dataclasses import replace

from lorexisvault.application import (
    ErrorCode,
    ListQuery,
    PackageInfo,
    PlainField,
    SecretText,
    SessionPhase,
)

from .app import (
    NEXT,
    PASSPHRASE,
    PASSWORD,
    RECOVERY,
    App,
    app,
    empty,
    invalid,
    login,
    note,
    refused,
)

__all__ = ["app", "empty"]

WRONG = "synthetic wrong phrase"


def test_a_backup_opens_with_the_same_passphrase_and_contents(app: App) -> None:
    one = app.add(login("one"))
    app.add(note("two"))
    copy = app.path("copy.lvault")
    info = app.service.back_up(copy, SecretText(PASSPHRASE))
    assert (info.records, info.file.name) == (2, "copy")
    # The session continues and later changes stay out of the copy.
    app.add(login("three"))

    assert app.service.select_vault(copy).phase is SessionPhase.LOCKED
    app.unlock()
    assert app.titles() == ["one", "two"]
    assert app.reveal(one.id, PlainField.PASSWORD) == PASSWORD


def test_a_backup_needs_the_right_passphrase_and_a_new_file(app: App) -> None:
    before = app.files()

    def back_up(name: str, passphrase: str = PASSPHRASE) -> PackageInfo:
        return app.service.back_up(app.path(name), SecretText(passphrase))

    with refused(ErrorCode.WRONG_PASSPHRASE):
        back_up("copy.lvault", WRONG)
    with refused(ErrorCode.ALREADY_EXISTS):
        back_up("main.lvault")
    with invalid("destination"):
        back_up("copy-wal")
    with refused(ErrorCode.IO):
        back_up("none/copy.lvault")
    assert app.files() == before
    app.service.lock()
    with refused(ErrorCode.LOCKED):
        back_up("copy.lvault")


def test_a_recovery_package_restores_equal_contents(app: App) -> None:
    one = app.add(replace(login("one"), tags=["alpha"]))
    app.add(note("two"))
    app.service.trash(one.id)
    one = app.service.untrash(one.id)
    package = app.path("main.age")
    vault_pass, recovery_pass = SecretText(PASSPHRASE), SecretText(RECOVERY)
    info = app.service.export_recovery(package, vault_pass, recovery_pass)
    assert (info.records, info.file.name) == (2, "main")
    # Checking and restoring need no session.
    app.service.close_vault()
    assert app.service.verify_recovery(package, recovery_pass, vault_pass).records == 2

    restored = app.path("restored.lvault")
    info = app.service.restore_recovery(package, recovery_pass, vault_pass, restored)
    assert (info.records, info.file.name) == (2, "restored")
    view = app.service.session()
    assert view.phase is SessionPhase.LOCKED
    assert view.vault is not None
    assert view.vault.name == "restored"
    app.unlock()
    assert app.titles() == ["one", "two"]
    copy = app.service.entry(app.service.list(ListQuery()).entries[0].id)
    assert app.reveal(copy.id, PlainField.PASSWORD) == PASSWORD
    # Restore gives records new identifiers and new ciphertext.
    assert copy.id != one.id
    assert copy.revision != one.revision
    assert replace(copy, id=one.id, revision=one.revision) == one


def test_each_wrong_passphrase_is_named_and_leaves_no_file(app: App) -> None:
    package = app.path("main.age")

    def export(passphrase: str, recovery: str) -> PackageInfo:
        return app.service.export_recovery(package, SecretText(passphrase), SecretText(recovery))

    def verify(recovery: str, passphrase: str) -> PackageInfo:
        return app.service.verify_recovery(package, SecretText(recovery), SecretText(passphrase))

    def restore(recovery: str, passphrase: str, name: str) -> PackageInfo:
        return app.service.restore_recovery(
            package, SecretText(recovery), SecretText(passphrase), app.path(name)
        )

    before = app.files()
    with refused(ErrorCode.WRONG_PASSPHRASE):
        export(WRONG, RECOVERY)
    with refused(ErrorCode.WEAK_PASSPHRASE):
        export(PASSPHRASE, "short")
    assert app.files() == before
    export(PASSPHRASE, RECOVERY)
    with refused(ErrorCode.ALREADY_EXISTS):
        export(PASSPHRASE, RECOVERY)

    before = app.files()
    with refused(ErrorCode.WRONG_RECOVERY_PASSPHRASE):
        verify(WRONG, PASSPHRASE)
    with refused(ErrorCode.WRONG_PASSPHRASE):
        verify(RECOVERY, WRONG)
    with refused(ErrorCode.WRONG_RECOVERY_PASSPHRASE):
        restore(WRONG, PASSPHRASE, "r.lvault")
    with refused(ErrorCode.WRONG_PASSPHRASE):
        restore(RECOVERY, NEXT, "r.lvault")
    with refused(ErrorCode.ALREADY_EXISTS):
        restore(RECOVERY, PASSPHRASE, "main.lvault")
    assert app.files() == before
    # The open vault was not affected.
    assert app.service.session().phase is SessionPhase.UNLOCKED

    with refused(ErrorCode.UNSUPPORTED_FILE):
        app.service.verify_recovery(app.vault, SecretText(RECOVERY), SecretText(PASSPHRASE))
    app.service.lock()
    with refused(ErrorCode.LOCKED):
        export(PASSPHRASE, RECOVERY)
