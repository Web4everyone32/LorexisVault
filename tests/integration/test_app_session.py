"""Creating, selecting, unlocking, idle locking and passphrase changes."""

from dataclasses import replace

import pytest

from lorexisvault.application import (
    ErrorCode,
    ListQuery,
    LockReason,
    PlainField,
    SecretText,
    SessionPhase,
    Settings,
)

from .app import NEXT, PASSPHRASE, App, app, empty, invalid, login, refused

__all__ = ["app", "empty"]

LIMIT = 5 * 60


def test_a_vault_is_created_unlocked_and_opens_again_with_its_passphrase(empty: App) -> None:
    assert empty.service.session().phase is SessionPhase.NO_VAULT
    with refused(ErrorCode.NOTHING_CHOSEN):
        empty.unlock()
    view = empty.create("new/folder/home.lvault")
    assert view.phase is SessionPhase.UNLOCKED
    assert view.vault is not None
    assert view.vault.name == "home"
    assert view.vault.location.endswith("folder")
    empty.add(login("one"))

    assert empty.service.lock()
    assert not empty.service.lock()
    assert empty.service.poll() is None
    with refused(ErrorCode.LOCKED):
        empty.service.list(ListQuery())
    for wrong in ("synthetic wrong one", "", "\ud800" * 12):
        with refused(ErrorCode.WRONG_PASSPHRASE):
            empty.unlock(wrong)
    assert empty.service.session().phase is SessionPhase.LOCKED
    empty.unlock()
    assert empty.titles() == ["one"]

    # The next start offers the same vault, locked.
    empty.restart()
    assert empty.service.session().phase is SessionPhase.LOCKED
    empty.unlock()
    assert empty.titles() == ["one"]


def test_a_wrong_passphrase_does_not_end_an_open_session(app: App) -> None:
    with refused(ErrorCode.WRONG_PASSPHRASE):
        app.unlock("synthetic wrong one")
    assert app.service.session().phase is SessionPhase.UNLOCKED


def test_new_passphrases_have_limits(empty: App) -> None:
    # Twelve characters, counted as characters and not as bytes.
    for weak in ("", "elevenchars", "x" * 1025, "é" * 11, "\ud800" * 12):
        with refused(ErrorCode.WEAK_PASSPHRASE):
            empty.create("main.lvault", weak)
    assert not empty.vault.exists()
    empty.create("main.lvault", "é" * 12)


def test_creation_refuses_existing_and_reserved_names(app: App) -> None:
    with refused(ErrorCode.ALREADY_EXISTS):
        app.create("main.lvault")
    for name in ("x.lvault-journal", "x-wal", "x-shm"):
        with invalid("destination"):
            app.create(name)
    # The open vault is not affected by a failure.
    assert app.service.session().phase is SessionPhase.UNLOCKED


def test_selecting_checks_the_file_and_locks_the_open_vault(app: App) -> None:
    app.add(login("one"))
    app.path("junk.lvault").write_bytes(b"\7" * 8192)
    app.path("short.lvault").write_bytes(b"short")
    for name in ("junk.lvault", "short.lvault"):
        with refused(ErrorCode.UNSUPPORTED_FILE):
            app.service.select_vault(app.path(name))
    with refused(ErrorCode.IO):
        app.service.select_vault(app.path("none.lvault"))
    assert app.service.session().phase is SessionPhase.UNLOCKED

    assert app.service.select_vault(app.vault).phase is SessionPhase.LOCKED
    app.unlock()
    assert app.titles() == ["one"]

    view = app.service.close_vault()
    assert (view.phase, view.vault) == (SessionPhase.NO_VAULT, None)
    with refused(ErrorCode.LOCKED):
        app.service.overview()


def test_a_missing_last_vault_is_offered_and_unlocks_once_it_is_back(app: App) -> None:
    away = app.path("away")
    app.vault.rename(away)
    app.restart()
    view = app.service.session()
    assert view.phase is SessionPhase.LOCKED
    assert view.vault is not None
    assert view.vault.name == "main"
    with refused(ErrorCode.IO):
        app.unlock()
    assert app.service.session().phase is SessionPhase.LOCKED
    # Nothing was created at the empty place.
    assert not app.vault.exists()
    away.rename(app.vault)
    app.unlock()

    # The whole folder is gone, as with a removed drive.
    app.create("drive/other.lvault")
    app.path("drive/other.lvault").unlink()
    app.path("drive").rmdir()
    app.restart()
    with refused(ErrorCode.IO):
        app.unlock()
    # The user can leave it for another vault.
    app.service.select_vault(app.vault)
    app.unlock()


def test_idle_time_locks_once_and_activity_restarts_it(app: App) -> None:
    app.clock.pass_(LIMIT - 1)
    assert app.service.poll() is None
    app.service.touch()
    app.clock.pass_(LIMIT - 1)
    assert app.service.poll() is None
    # Using the vault is not activity by itself.
    app.titles()
    app.add(login("one"))
    app.clock.pass_(1)
    assert app.service.poll() is LockReason.IDLE
    assert app.service.poll() is None
    assert app.service.session().phase is SessionPhase.LOCKED
    # Unlocking is.
    app.unlock()
    app.clock.pass_(LIMIT - 1)
    assert app.service.poll() is None


def test_sleep_past_the_limit_locks(app: App) -> None:
    app.clock.sleep(LIMIT - 1)
    assert app.service.poll() is None
    app.clock.sleep(1)
    assert app.service.poll() is LockReason.SLEEP


@pytest.mark.parametrize("touched", [True, False])
def test_activity_after_sleep_does_not_revive_the_session(app: App, touched: bool) -> None:
    entry_id = app.add(login("one")).id
    app.clock.sleep(LIMIT)
    # Without a touch, the request alone notices the limit.
    if touched:
        app.service.touch()
    with refused(ErrorCode.LOCKED):
        app.reveal(entry_id, PlainField.PASSWORD)
    assert app.service.session().phase is SessionPhase.LOCKED
    assert app.service.poll() is LockReason.SLEEP


def test_a_wall_clock_set_back_does_not_extend_the_limit(app: App) -> None:
    app.clock.set_back(24 * 3600)
    app.clock.pass_(LIMIT - 1)
    assert app.service.poll() is None
    app.clock.pass_(1)
    assert app.service.poll() is LockReason.IDLE

    # Set back, noticed by a poll, then asleep past the limit.
    app.unlock()
    app.clock.pass_(10)
    app.clock.set_back(24 * 3600)
    assert app.service.poll() is None
    app.clock.sleep(LIMIT)
    assert app.service.poll() is LockReason.SLEEP


def test_a_shorter_limit_applies_at_once(app: App) -> None:
    app.clock.pass_(120)
    assert app.service.poll() is None
    app.service.set_settings(replace(Settings(), auto_lock_minutes=2))
    assert app.service.poll() is LockReason.IDLE


def test_the_session_works_after_a_passphrase_change_and_a_rotation(app: App) -> None:
    first = app.add(login("one"))

    def change(current: str, following: str) -> None:
        app.service.change_passphrase(SecretText(current), SecretText(following))

    with refused(ErrorCode.WEAK_PASSPHRASE):
        change(PASSPHRASE, "short")
    with refused(ErrorCode.WRONG_PASSPHRASE):
        change("synthetic wrong one", NEXT)
    change(PASSPHRASE, NEXT)
    app.add(login("two"))
    with refused(ErrorCode.WRONG_PASSPHRASE):
        app.service.rotate_key(SecretText(PASSPHRASE))
    app.service.rotate_key(SecretText(NEXT))
    app.add(login("three"))
    # The contents are the same, so an edit begun before can still be saved.
    assert app.service.entry(first.id).revision == first.revision

    app.service.lock()
    with refused(ErrorCode.WRONG_PASSPHRASE):
        app.unlock()
    app.unlock(NEXT)
    assert app.titles() == ["one", "three", "two"]
