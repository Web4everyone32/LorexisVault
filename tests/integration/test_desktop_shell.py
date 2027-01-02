"""How locking, switching vaults, and copying work together."""

import threading
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest

from lorexisvault.application import (
    ErrorCode,
    LockReason,
    PlainField,
    SecretText,
    Service,
    SessionPhase,
    Settings,
    Theme,
)
from lorexisvault.core import KdfProfile
from lorexisvault.desktop.clipboard import Cleared
from lorexisvault.desktop.shell import Copied, Notice, Shell, _Reply

from .app import NEXT, PASSPHRASE, FakeClock, login, refused
from .desktop import Clipboard

LONG = 6 * 60
"""Past the default idle limit."""


class Bare:
    """A shell without a vault."""

    def __init__(self, directory: Path) -> None:
        self.dir = directory
        clip = Clipboard()
        self.clock, self.board = clip.clock, clip.board
        self.notices: list[Notice] = []
        self.shell = Shell(self.service("config"), clip.keeper, self.notices.append)

    def service(self, config: str) -> Service:
        return Service(self.dir / config, self.clock, KdfProfile.V1_MINIMUM)

    def copy_value(self, text: str = "synthetic") -> Copied:
        return self.shell.copy_value(SecretText(text))

    def copied(self) -> bool:
        return self.board.contents is not None

    def round(self) -> None:
        """One round of both timers."""
        self.shell.poll()
        self.shell.tend_clipboard()


class Open(Bare):
    """A shell with an open vault that holds one login."""

    def __init__(self, directory: Path) -> None:
        super().__init__(directory)
        self.main = directory / "main.lvault"
        self.shell.choose_new_vault(self.main)
        self.shell.create_vault(SecretText(PASSPHRASE))
        self.id = self.shell.service.save(login("synthetic")).id
        assert self.notices == []

    def copy(self) -> Copied:
        return self.shell.copy_field(self.id, PlainField.PASSWORD)

    def unlock(self) -> None:
        self.shell.unlock(SecretText(PASSPHRASE))

    def expire(self) -> None:
        """Let the service notice by itself that the session expired."""
        self.clock.pass_(LONG)
        self.shell.service.touch()

    @property
    def locks(self) -> list[LockReason]:
        return [notice for notice in self.notices if isinstance(notice, LockReason)]

    def change_elsewhere(self) -> None:
        """Change the passphrase as another program would, and run into it."""
        other = self.service("other")
        other.select_vault(self.main)
        other.unlock(SecretText(PASSPHRASE))
        other.change_passphrase(SecretText(PASSPHRASE), SecretText(NEXT))
        with refused(ErrorCode.CONFLICT):
            self.shell.service.save(login("synthetic"))
        assert not self.shell.unlocked

    def copy_while(self, happen: Callable[[], object]) -> None:
        """Copy the password, with something happening once it has been read."""

        def read(service: Service) -> SecretText:
            value = service.reveal(self.id, PlainField.PASSWORD)
            happen()
            return value

        self.shell._copy(True, read)


@pytest.fixture
def bare(tmp_path: Path) -> Bare:
    return Bare(tmp_path)


@pytest.fixture
def open_(tmp_path: Path) -> Open:
    return Open(tmp_path)


# ----- The clipboard -------------------------------------------------------


def test_the_timer_reports_a_cleared_clipboard(bare: Bare) -> None:
    copied = bare.copy_value()
    bare.shell.tend_clipboard()
    assert bare.notices == []
    bare.clock.pass_(copied.clears_in_seconds)
    bare.shell.tend_clipboard()
    bare.shell.tend_clipboard()
    assert bare.notices == [Cleared.REMOVED]
    assert not bare.copied()


def test_a_failed_clear_is_reported_once_and_then_how_it_ended(bare: Bare) -> None:
    bare.copy_value()
    bare.clock.pass_(3600)
    bare.board.refuse = True
    bare.shell.tend_clipboard()
    bare.shell.tend_clipboard()
    bare.board.refuse = False
    bare.shell.tend_clipboard()
    assert bare.notices == [Cleared.FAILED, Cleared.REMOVED]


def test_a_later_clearing_resolves_a_reported_failure(bare: Bare) -> None:
    bare.copy_value()
    bare.board.refuse = True
    bare.shell._clear_wanted = True
    bare.shell.tend_clipboard()
    bare.board.refuse = False
    bare.shell._drop_copies()
    bare.shell._drop_copies()
    assert bare.notices == [Cleared.FAILED, Cleared.REMOVED]


def test_a_failure_that_was_answered_is_resolved_by_an_event(bare: Bare) -> None:
    bare.copy_value()
    bare.board.refuse = True
    with refused(ErrorCode.CLIPBOARD):
        bare.shell.clear_clipboard()
    bare.board.refuse = False
    bare.shell._drop_copies()
    bare.shell.tend_clipboard()
    assert bare.notices == [Cleared.REMOVED]


def test_a_new_copy_resolves_a_failure_without_an_event(bare: Bare) -> None:
    bare.copy_value()
    bare.board.refuse = True
    with refused(ErrorCode.CLIPBOARD):
        bare.shell.clear_clipboard()
    bare.board.refuse = False
    bare.copy_value("another")
    bare.shell.tend_clipboard()
    assert bare.notices == []


def test_a_copy_that_overlaps_a_lock_is_refused(bare: Bare) -> None:
    def read(_: Service) -> SecretText:
        bare.shell.lock()
        return SecretText("synthetic")

    with refused(ErrorCode.LOCKED):
        bare.shell._copy(False, read)
    assert not bare.copied()


def test_a_refused_clipboard_is_an_error(bare: Bare) -> None:
    bare.board.refuse = True
    with refused(ErrorCode.CLIPBOARD):
        bare.copy_value()
    with refused(ErrorCode.CLIPBOARD):
        bare.shell.clear_clipboard()
    bare.board.refuse = False
    # The refused copy never got there.
    assert bare.shell.clear_clipboard() is Cleared.REPLACED


def test_shutting_down_clears_the_clipboard(bare: Bare) -> None:
    bare.copy_value()
    bare.shell.shut_down()
    assert not bare.copied()


def test_shutting_down_does_not_wait_long_for_a_held_clipboard(bare: Bare) -> None:
    bare.copy_value()
    bare.board.refuse = True
    start = time.monotonic()
    bare.shell.shut_down()
    assert time.monotonic() - start < 5


# ----- Choices and dialogs -------------------------------------------------


def test_operations_without_a_choice_say_so(bare: Bare) -> None:
    with refused(ErrorCode.NOTHING_CHOSEN):
        bare.shell.create_vault(SecretText("synthetic passphrase"))
    with refused(ErrorCode.NOTHING_CHOSEN):
        _ = bare.shell.package
    bare.shell.choose_package(Path("a.lvrecovery"))
    assert bare.shell.package == Path("a.lvrecovery")


def test_a_refused_passphrase_keeps_the_choice(bare: Bare) -> None:
    bare.shell.choose_new_vault(bare.dir / "main.lvault")
    with refused(ErrorCode.WEAK_PASSPHRASE):
        bare.shell.create_vault(SecretText("short"))
    assert bare.shell.create_vault(SecretText(PASSPHRASE)).phase is SessionPhase.UNLOCKED
    with refused(ErrorCode.NOTHING_CHOSEN):
        bare.shell.create_vault(SecretText(PASSPHRASE))


def test_only_one_dialog_opens_at_a_time(bare: Bare) -> None:
    with bare.shell.dialog(), refused(ErrorCode.DIALOG_OPEN), bare.shell.dialog():
        pass
    with bare.shell.dialog():
        pass


# ----- Ending a session ----------------------------------------------------


def test_a_user_lock_ends_the_session_and_clears_the_clipboard(open_: Open) -> None:
    open_.copy()
    assert open_.copied()
    open_.shell.lock()
    open_.shell.lock()
    open_.round()
    assert not open_.copied()
    assert open_.locks == [LockReason.USER]
    with refused(ErrorCode.LOCKED):
        open_.copy()


def test_an_idle_lock_clears_the_clipboard_before_its_limit(open_: Open) -> None:
    settings = replace(open_.shell.settings, auto_lock_minutes=1, clipboard_seconds=300)
    open_.shell.set_settings(settings, lambda _: None)
    open_.copy()
    open_.clock.pass_(59)
    open_.round()
    assert open_.copied()
    assert open_.locks == []
    open_.clock.pass_(1)
    open_.round()
    open_.round()
    assert not open_.copied()
    assert open_.locks == [LockReason.IDLE]


def test_a_blocked_clipboard_does_not_stop_the_idle_timer(open_: Open) -> None:
    with open_.shell._clipboard_lock:
        open_.clock.pass_(LONG)
        timer = threading.Thread(target=open_.shell.poll, daemon=True)
        timer.start()
        timer.join(5)
        assert not timer.is_alive()
    assert open_.locks == [LockReason.IDLE]


def test_a_vault_changed_elsewhere_locks_and_clears_the_clipboard(open_: Open) -> None:
    open_.copy()
    open_.change_elsewhere()
    open_.round()
    open_.round()
    assert not open_.copied()
    assert open_.locks == [LockReason.CHANGED]


# ----- Copies that overlap a lock ------------------------------------------


@pytest.mark.parametrize("end", [Open.expire, Open.change_elsewhere])
def test_a_copy_is_refused_once_the_service_has_locked(
    open_: Open, end: Callable[[Open], None]
) -> None:
    with refused(ErrorCode.LOCKED):
        open_.copy_while(lambda: end(open_))
    assert not open_.copied()


def test_a_copy_that_is_just_ahead_of_an_idle_lock_is_cleared(open_: Open) -> None:
    def expire() -> None:
        # The service locks after the last check, while the text is placed.
        open_.clock.pass_(LONG)
        assert not open_.shell.unlocked

    open_.board.before_set = expire
    open_.copy()
    assert open_.copied()
    open_.shell.poll()
    # This would clear nothing if only the copy's own limit counted.
    open_.shell.tend_clipboard()
    assert not open_.copied()
    assert open_.locks == [LockReason.IDLE]


def test_a_copy_from_an_ended_session_does_not_reach_the_next_one(open_: Open) -> None:
    def reopen() -> None:
        open_.expire()
        open_.unlock()

    with refused(ErrorCode.LOCKED):
        open_.copy_while(reopen)
    assert not open_.copied()
    assert open_.locks == [LockReason.IDLE]


def test_a_generated_password_does_not_outlast_an_idle_lock(open_: Open) -> None:
    def read(_: Service) -> SecretText:
        open_.clock.pass_(LONG)
        open_.shell.poll()
        return SecretText("synthetic")

    with refused(ErrorCode.LOCKED):
        open_.shell._copy(False, read)
    assert not open_.copied()


def test_a_generated_password_needs_no_session(open_: Open) -> None:
    open_.shell.close_vault()
    open_.copy_value()
    open_.round()
    assert open_.copied()


def test_clearing_after_an_earlier_lock_spares_a_new_copy(open_: Open) -> None:
    open_.copy()
    open_.expire()
    open_.unlock()
    open_.copy()
    open_.shell.tend_clipboard()
    assert open_.copied()
    open_.expire()
    open_.round()
    assert not open_.copied()


# ----- Switching vaults ----------------------------------------------------


def test_a_reply_that_shows_the_new_session_needs_no_event(open_: Open) -> None:
    open_.copy()
    assert open_.shell.select_vault(open_.main).phase is SessionPhase.LOCKED
    assert not open_.copied()

    open_.unlock()
    open_.copy()
    open_.shell.choose_new_vault(open_.dir / "second.lvault")
    assert open_.shell.create_vault(SecretText(PASSPHRASE)).phase is SessionPhase.UNLOCKED
    assert not open_.copied()

    assert open_.shell.close_vault().phase is SessionPhase.NO_VAULT
    open_.round()
    assert open_.locks == []


def test_a_reply_that_hides_the_end_of_a_session_comes_with_an_event(open_: Open) -> None:
    # Restoring selects the new vault but replies only with its name.
    open_.copy()
    with open_.shell._switch(_Reply.OTHER):
        open_.shell.service.select_vault(open_.main)
    open_.round()
    assert not open_.copied()
    assert open_.locks == [LockReason.USER]


def test_a_failed_switch_keeps_the_session(open_: Open) -> None:
    open_.copy()
    with refused(ErrorCode.IO):
        open_.shell.select_vault(open_.dir / "missing.lvault")
    open_.round()
    assert open_.shell.unlocked
    assert open_.copied()
    assert open_.locks == []


def test_a_session_that_expires_during_a_failed_switch_is_announced_once(open_: Open) -> None:
    open_.copy()
    with refused(ErrorCode.IO), open_.shell._switch(_Reply.VIEW):
        open_.expire()
        open_.shell.service.select_vault(open_.dir / "missing.lvault")
    assert not open_.copied()
    open_.round()
    assert open_.locks == [LockReason.IDLE]


def test_a_session_that_the_timer_ends_during_a_switch_is_announced_once(open_: Open) -> None:
    with open_.shell._switch(_Reply.OTHER):
        open_.clock.pass_(LONG)
        open_.shell.poll()
        open_.shell.service.select_vault(open_.main)
    open_.round()
    assert open_.locks == [LockReason.IDLE]


def test_an_unreported_lock_survives_the_next_switch(open_: Open) -> None:
    open_.copy()
    open_.expire()
    open_.shell.select_vault(open_.main)
    open_.round()
    assert not open_.copied()
    assert open_.locks == [LockReason.IDLE]


def test_creating_a_vault_announces_an_old_session_that_expired_meanwhile(
    open_: Open, monkeypatch: pytest.MonkeyPatch
) -> None:
    open_.copy()
    second = open_.dir / "second.lvault"
    open_.shell.choose_new_vault(second)
    read = FakeClock.wall
    passed: list[bool] = []

    def wall(clock: FakeClock) -> float:
        # At the first look at the clock after the file was written.
        if second.exists() and not passed:
            passed.append(True)
            clock.pass_(LONG)
        return read(clock)

    monkeypatch.setattr(FakeClock, "wall", wall)
    with refused(ErrorCode.LOCKED):
        open_.shell.create_vault(SecretText(PASSPHRASE))
    assert passed
    open_.round()
    assert not open_.copied()
    assert open_.locks == [LockReason.IDLE]


def test_unlocking_reports_an_earlier_lock_first(open_: Open) -> None:
    open_.copy()
    open_.expire()
    open_.unlock()
    assert open_.locks == [LockReason.IDLE]
    assert not open_.copied()
    open_.round()
    assert open_.shell.unlocked
    assert open_.locks == [LockReason.IDLE]


def test_the_user_can_lock_while_a_vault_is_being_unlocked(open_: Open) -> None:
    open_.shell.lock()
    real = open_.shell.service.unlock

    def slow(passphrase: SecretText) -> object:
        view = real(passphrase)
        open_.shell.lock()
        return view

    open_.shell.service.unlock = slow  # type: ignore[method-assign, assignment]
    with refused(ErrorCode.LOCKED):
        open_.unlock()
    assert open_.locks == [LockReason.USER, LockReason.USER]


# ----- Settings ------------------------------------------------------------


def test_concurrent_settings_end_with_the_stored_ones(bare: Bare) -> None:
    entered, release = threading.Event(), threading.Event()
    applied: list[Theme] = []

    def first(settings: Settings) -> None:
        entered.set()
        assert release.wait(10)
        applied.append(settings.theme)

    def change(theme: Theme, apply: Callable[[Settings], None]) -> threading.Thread:
        settings = replace(Settings(), theme=theme)
        thread = threading.Thread(target=bare.shell.set_settings, args=(settings, apply))
        thread.start()
        return thread

    threads = [change(Theme.DARK, first)]
    assert entered.wait(10)
    # Reading does not wait for the call that is still at work.
    assert bare.shell.settings.theme is Theme.DARK
    threads.append(change(Theme.LIGHT, lambda settings: applied.append(settings.theme)))
    time.sleep(0.1)
    assert bare.shell.service.settings().theme is Theme.DARK
    release.set()
    for thread in threads:
        thread.join()
    assert applied == [Theme.DARK, Theme.LIGHT]
    assert bare.shell.settings == bare.shell.service.settings()
    assert bare.shell.settings.theme is Theme.LIGHT
