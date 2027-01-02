"""Interleavings of operations with locking and vault switches.

Each test acts from inside an operation, at a named stage, so nothing depends
on timing. A call that waited for the operation would deadlock the test.
"""

import enum
import threading
import weakref
from collections.abc import Callable
from typing import Any

import pytest

from lorexisvault.application import (
    ErrorCode,
    ListQuery,
    LockReason,
    PlainField,
    SecretText,
    Service,
    SessionPhase,
)
from lorexisvault.storage import VaultStore

from .app import NEXT, PASSPHRASE, RECOVERY, App, login, refused

service_module: Any = __import__("lorexisvault.application.service", fromlist=["Open"])


class Stage(enum.Enum):
    QUEUED = enum.auto()
    """About to wait for other operations."""
    OPENED = enum.auto()
    """A session was made but not installed."""
    STAGED = enum.auto()
    """A change is ready but not written."""
    COMMITTED = enum.auto()
    COPIED = enum.auto()
    RESTORED = enum.auto()
    READ = enum.auto()


class Hooked(App):
    """The vault ``a.lvault`` is open and ``b.lvault`` is next to it."""

    hook: Callable[[Stage], None] = staticmethod(lambda _: None)

    def at(self, stage: Stage, action: Callable[[], object]) -> None:
        """Run ``action`` once, when an operation first reaches ``stage``."""
        pending = [action]

        def hook(reached: Stage) -> None:
            if reached is stage and pending:
                pending.pop()()

        self.hook = hook

    def session(self) -> "weakref.ref[Any] | None":
        opened = self.service._state.open
        return None if opened is None else weakref.ref(opened)

    def phase(self) -> SessionPhase:
        return self.service.session().phase

    def name(self) -> str:
        vault = self.service.session().vault
        assert vault is not None
        return vault.name


@pytest.fixture
def app(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> Hooked:
    app = Hooked(tmp_path)
    for name in ("b.lvault", "a.lvault"):
        assert app.create(name).phase is SessionPhase.UNLOCKED

    class Queue:
        """The operations lock, announcing each wait."""

        def __init__(self) -> None:
            self.lock = threading.Lock()

        def __enter__(self) -> None:
            app.hook(Stage.QUEUED)
            self.lock.acquire()

        def __exit__(self, *_: object) -> None:
            self.lock.release()

    def around(
        target: Any, name: str, before: Stage | None = None, after: Stage | None = None
    ) -> None:
        original = getattr(target, name)

        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if before:
                app.hook(before)
            result = original(*args, **kwargs)
            if after:
                app.hook(after)
            return result

        monkeypatch.setattr(target, name, wrapper)

    monkeypatch.setattr(app.service, "_ops", Queue())
    around(service_module, "Open", after=Stage.OPENED)
    around(Service, "_commit", before=Stage.STAGED)
    around(VaultStore, "commit", after=Stage.COMMITTED)
    around(VaultStore, "backup_to", after=Stage.COPIED)
    around(service_module, "restore_vault", after=Stage.RESTORED)
    around(service_module.entries, "reveal", after=Stage.READ)
    around(service_module.entries, "list_entries", after=Stage.READ)
    return app


@pytest.mark.parametrize("stage", [Stage.QUEUED, Stage.OPENED])
def test_lock_during_an_unlock_discards_it(app: Hooked, stage: Stage) -> None:
    assert app.service.lock()

    def action() -> None:
        # The vault is already locked, and the lock must still count.
        assert app.phase() is SessionPhase.LOCKED
        assert app.service.poll() is None
        assert not app.service.lock()

    app.at(stage, action)
    assert app.unlock().phase is SessionPhase.LOCKED
    assert app.session() is None
    with refused(ErrorCode.LOCKED):
        app.service.overview()
    assert app.unlock().phase is SessionPhase.UNLOCKED


def test_a_vault_switch_during_an_unlock_discards_it(app: Hooked) -> None:
    app.service.lock()
    app.at(Stage.OPENED, lambda: app.service.select_vault(app.path("b.lvault")))
    assert app.unlock().phase is SessionPhase.LOCKED
    assert app.name() == "b"
    app.at(Stage.OPENED, app.service.close_vault)
    assert app.unlock().phase is SessionPhase.NO_VAULT
    assert app.session() is None


def test_a_save_completes_after_a_lock_and_drops_its_key(app: Hooked) -> None:
    for stage, title in ((Stage.STAGED, "first"), (Stage.COMMITTED, "second")):
        before = app.session()
        assert before is not None
        held: list[bool] = []

        def action(before: "weakref.ref[Any]" = before, held: list[bool] = held) -> None:
            assert app.service.lock()
            # The running save still holds the key it writes with.
            held.append(before() is not None)

        app.at(stage, action)
        app.service.save(login(title))
        assert held == [True]
        assert before() is None
        assert app.session() is None
        assert app.phase() is SessionPhase.LOCKED
        app.unlock()
    assert app.titles() == ["first", "second"]


def test_locking_overwrites_the_vault_key(app: Hooked, monkeypatch: pytest.MonkeyPatch) -> None:
    opened = app.service._state.open
    assert opened is not None
    key = bytes(opened.vault._key.expose_secret())
    del opened
    crypto: Any = __import__("lorexisvault.crypto", fromlist=["wipe"])
    wiped: list[bytes] = []
    original = crypto.wipe

    def record(buffer: bytearray) -> None:
        wiped.append(bytes(buffer))
        original(buffer)
        assert not any(buffer)

    monkeypatch.setattr(crypto, "wipe", record)
    app.service.lock()
    assert key in wiped


def test_a_passphrase_change_completes_after_a_lock(app: Hooked) -> None:
    app.service.save(login("kept"))
    before = app.session()
    assert before is not None

    def action() -> None:
        assert app.service.lock()
        assert app.phase() is SessionPhase.LOCKED
        assert app.service.poll() is None

    app.at(Stage.STAGED, action)
    app.service.change_passphrase(SecretText(PASSPHRASE), SecretText(NEXT))
    assert app.session() is None
    assert before() is None
    with refused(ErrorCode.WRONG_PASSPHRASE):
        app.unlock()
    app.unlock(NEXT)
    assert app.titles() == ["kept"]


def test_a_rotation_completes_in_its_own_vault_after_a_switch(app: Hooked) -> None:
    app.service.save(login("kept"))
    app.at(Stage.STAGED, lambda: app.service.select_vault(app.path("b.lvault")))
    app.service.rotate_key(SecretText(PASSPHRASE))
    assert (app.phase(), app.name()) == (SessionPhase.LOCKED, "b")
    app.unlock()
    assert app.titles() == []
    app.service.select_vault(app.path("a.lvault"))
    app.unlock()
    assert app.titles() == ["kept"]


def test_a_queued_save_does_not_continue_in_a_later_session(app: Hooked) -> None:
    def again() -> None:
        # The same vault, unlocked again while the save waits.
        app.service.lock()
        app.unlock()

    def another() -> None:
        app.service.select_vault(app.path("b.lvault"))
        app.unlock()

    app.at(Stage.QUEUED, again)
    with refused(ErrorCode.LOCKED):
        app.service.save(login("lost"))
    assert app.titles() == []
    app.at(Stage.QUEUED, another)
    with refused(ErrorCode.LOCKED):
        app.service.save(login("misplaced"))
    assert app.name() == "b"
    assert app.titles() == []


def test_a_save_that_waits_for_a_rotation_uses_the_new_key(app: Hooked) -> None:
    queued = threading.Event()
    saved: list[str] = []
    saver = threading.Thread(target=lambda: saved.append(app.service.save(login("after")).title))

    def hook(stage: Stage) -> None:
        if stage is Stage.STAGED and saver.ident is None:
            saver.start()
            # Go on only when the save has started under the old key.
            assert queued.wait(30)
        elif stage is Stage.QUEUED and saver.ident is not None:
            queued.set()

    app.hook = hook
    app.service.rotate_key(SecretText(PASSPHRASE))
    saver.join(30)
    assert saved == ["after"]
    assert app.titles() == ["after"]
    app.service.lock()
    app.unlock()
    assert app.titles() == ["after"]


def test_concurrent_saves_are_all_kept(app: Hooked) -> None:
    threads = [
        threading.Thread(target=app.service.save, args=(login(f"entry {number}"),))
        for number in range(8)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert app.titles() == [f"entry {number}" for number in range(8)]


def test_a_value_read_while_locking_is_withheld(app: Hooked) -> None:
    entry_id = app.service.save(login("one")).id
    app.at(Stage.READ, app.service.lock)
    with refused(ErrorCode.LOCKED):
        app.reveal(entry_id, PlainField.PASSWORD)
    app.unlock()

    def again() -> None:
        # A lock and an unlock in between end the read as well.
        app.service.lock()
        app.unlock()

    app.at(Stage.READ, again)
    with refused(ErrorCode.LOCKED):
        app.service.list(ListQuery())


def test_an_idle_lock_during_a_save_is_kept_and_reported(app: Hooked) -> None:
    app.at(Stage.STAGED, lambda: app.clock.pass_(5 * 60))
    app.service.save(login("one"))
    assert app.phase() is SessionPhase.LOCKED
    assert app.service.poll() is LockReason.IDLE
    assert app.service.poll() is None


def test_a_lock_during_creation_leaves_the_new_vault_locked(app: Hooked) -> None:
    app.at(Stage.OPENED, app.service.lock)
    assert app.create("c.lvault").phase is SessionPhase.LOCKED
    assert app.name() == "c"
    assert app.session() is None


def test_a_later_selection_wins_over_a_creation_and_a_restore(app: Hooked) -> None:
    def choose() -> None:
        app.service.select_vault(app.path("b.lvault"))

    app.at(Stage.OPENED, choose)
    assert app.create("c.lvault").phase is SessionPhase.LOCKED
    assert app.name() == "b"
    assert app.path("c.lvault").exists()

    app.unlock()
    package = app.path("b.age")
    app.service.export_recovery(package, SecretText(PASSPHRASE), SecretText(RECOVERY))
    app.at(Stage.RESTORED, choose)
    app.service.restore_recovery(
        package, SecretText(RECOVERY), SecretText(PASSPHRASE), app.path("d.lvault")
    )
    assert app.name() == "b"
    assert app.path("d.lvault").exists()


def test_a_backup_that_fails_verification_is_removed(app: Hooked) -> None:
    app.service.save(login("one"))
    copy = app.path("copy.lvault")

    def damage() -> None:
        # Locking does not wait for the backup.
        assert app.service.lock()
        data = copy.read_bytes()
        copy.write_bytes(data[: len(data) // 2])

    app.at(Stage.COPIED, damage)
    with pytest.raises(Exception, match=r"."):
        app.service.back_up(copy, SecretText(PASSPHRASE))
    assert not copy.exists()


def test_an_unexpected_failure_does_not_disable_the_service(app: Hooked) -> None:
    def fail() -> None:
        with app.service._state_lock:
            raise RuntimeError("synthetic failure")

    app.at(Stage.STAGED, fail)
    with pytest.raises(RuntimeError, match="synthetic failure"):
        app.service.save(login("one"))
    app.service.save(login("two"))
    assert app.titles() == ["two"]
    assert app.service.lock()
    assert app.unlock().phase is SessionPhase.UNLOCKED
