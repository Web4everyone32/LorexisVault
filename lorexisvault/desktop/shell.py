"""What the commands, the timers, and the window events share."""

import enum
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from lorexisvault.application import (
    AppError,
    ErrorCode,
    FieldRef,
    LockReason,
    PackageInfo,
    SecretText,
    Service,
    SessionPhase,
    SessionView,
    Settings,
    VaultRef,
)

from .clipboard import Cleared, Keeper, UnavailableError

type Notice = LockReason | Cleared
"""Something the interface must hear about without asking: why the session
ended, or how clearing the clipboard after its limit went. A failure to clear
is reported once and retried until it ends another way."""


@dataclass(frozen=True, slots=True)
class Copied:
    clears_in_seconds: int


class _Reply(enum.Enum):
    """What the reply to an operation tells the interface about the session."""

    VIEW = enum.auto()
    """A successful reply shows the session, open or not."""
    OPENED = enum.auto()
    """A successful reply shows an open session. If there is none, the reply
    is an error."""
    OTHER = enum.auto()
    """The reply is about something else."""


class Shell:
    def __init__(
        self, service: Service, clipboard: Keeper, notify: Callable[[Notice], None]
    ) -> None:
        self.service = service
        self._clipboard = clipboard
        self._clipboard_lock = threading.Lock()
        self._notify = notify
        self._epoch = object()
        """Replaced at every lock and unlock. A copy that began before one must
        not finish after it."""
        self._ends = 0
        """Counts announced session ends."""
        self._ends_lock = threading.Lock()
        """Held while the service locks, so that each end is announced by
        exactly one caller."""
        self._clear_wanted = False
        """An idle lock left the clipboard to be cleared."""
        self._clear_failed = False
        """Changes only while the clipboard is held."""
        self._settings = service.settings()
        self._settings_turn = threading.Lock()
        """Held while settings are stored and applied."""
        self._new_vault: Path | None = None
        self._package: Path | None = None
        self._dialog = threading.Lock()

    # Settings.

    @property
    def settings(self) -> Settings:
        """The last known settings, without waiting for a write."""
        return self._settings

    def set_settings(self, settings: Settings, apply: Callable[[Settings], None]) -> Settings:
        """Store new settings and ``apply`` them.

        One call finishes before the next starts, so the last one stored is
        the one in effect.
        """
        with self._settings_turn:
            self._settings = self.service.set_settings(settings)
            apply(self._settings)
            return self._settings

    # Ending a session.

    @property
    def unlocked(self) -> bool:
        return self.service.session().phase is SessionPhase.UNLOCKED

    def require_unlocked(self) -> None:
        if not self.unlocked:
            raise AppError(ErrorCode.LOCKED)

    def lock(self) -> None:
        """Lock at the user's request. May wait for the clipboard."""
        with self._ends_lock:
            ended = self.service.lock()
            self._ends += ended
        try:
            if ended:
                self._notify(LockReason.USER)
        finally:
            self._drop_copies()

    def poll(self) -> None:
        """Lock if the idle limit has passed, and take up a lock that the
        service made during another call.

        Never waits for the clipboard, so a program that blocks the clipboard
        cannot keep the vault open.
        """
        self._observe()

    def _observe(self) -> tuple[bool, int]:
        """Announce a lock that the service made by itself.

        Returns whether a session is open and the count of ends at that
        moment.
        """
        with self._ends_lock:
            was_open = self.unlocked
            reason = self.service.poll()
            self._ends += reason is not None
            ends = self._ends
        if reason is not None:
            self._epoch = object()
            self._clear_wanted = True
            self._notify(reason)
        return was_open and reason is None, ends

    def _drop_copies(self) -> None:
        self._epoch = object()
        with self._clipboard_lock:
            cleared = self._clipboard.clear()
            resolved = cleared is not Cleared.FAILED and self._clear_failed
            if resolved:
                self._clear_failed = False
        # The interface still shows that an earlier attempt failed.
        if resolved:
            self._notify(cleared)

    def _take_wanted(self) -> bool:
        """Whether an idle lock left the clipboard to be cleared."""
        wanted = self._clear_wanted
        if wanted:
            self._clear_wanted = False
        return wanted

    def tend_clipboard(self) -> None:
        """Clear the clipboard when due or after an idle lock.

        This may wait for another program, so it has a thread of its own.
        """
        with self._clipboard_lock:
            wanted = self._take_wanted()
            cleared = self._clipboard.clear() if wanted else self._clipboard.tick()
            failed, failed_before = cleared is Cleared.FAILED, self._clear_failed
            self._clear_failed = failed
        if (cleared is not Cleared.NOTHING or failed_before) and not (failed and failed_before):
            self._notify(cleared)

    def shut_down(self) -> None:
        """Lock and clear the clipboard before the process ends.

        This tries for about a second if another program holds the clipboard.
        The caller must not wait for it without a limit.
        """
        self.service.lock()
        self._drop_copies()
        for _ in range(20):
            with self._clipboard_lock:
                if self._clipboard.clear() is not Cleared.FAILED:
                    return
            time.sleep(0.05)

    # Choosing and opening a vault.

    def choose_new_vault(self, path: Path) -> VaultRef:
        self._new_vault = path
        return VaultRef.of(path)

    def create_vault(self, passphrase: SecretText) -> SessionView:
        # The choice stays for another try if the passphrase is refused.
        path = self._new_vault
        if path is None:
            raise AppError(ErrorCode.NOTHING_CHOSEN)
        with self._switch(_Reply.OPENED):
            self.service.create_vault(path, passphrase)
        self._new_vault = None
        return self._opened()

    def select_vault(self, path: Path) -> SessionView:
        with self._switch(_Reply.VIEW):
            return self.service.select_vault(path)

    def close_vault(self) -> SessionView:
        with self._switch(_Reply.VIEW):
            return self.service.close_vault()

    def unlock(self, passphrase: SecretText) -> SessionView:
        with self._switch(_Reply.OPENED):
            self.service.unlock(passphrase)
        return self._opened()

    def _opened(self) -> SessionView:
        """The session as it is now.

        It may have been locked again meanwhile. If that ended a session, the
        interface has been told or is told at the next poll.
        """
        view = self.service.session()
        if view.phase is not SessionPhase.UNLOCKED:
            raise AppError(ErrorCode.LOCKED)
        return view

    @contextmanager
    def _switch(self, reply: _Reply) -> Iterator[None]:
        """Around an operation that opens, replaces, or closes a session.

        Announces the end of the session before it if the reply does not show
        it.
        """
        # The service forgets an unreported lock when it selects or opens a
        # vault, so take that up first.
        was_unlocked, before = self._observe()
        succeeded = False
        try:
            yield
            succeeded = True
        finally:
            with self._ends_lock:
                # The service may have locked during the operation, for a
                # reason of its own that nobody has announced.
                reason = self.service.poll()
                replaced = was_unlocked and not self.unlocked and self._ends == before
                ended = reason is not None or replaced
                self._ends += ended
            hidden = not succeeded or reply is not _Reply.VIEW
            if reason is None and replaced and hidden:
                # Creating leaves an open session unless the old one expired
                # meanwhile, and the service then no longer says how.
                reason = LockReason.IDLE if reply is _Reply.OPENED else LockReason.USER
            if reason is not None:
                self._notify(reason)
            if ended or succeeded:
                self._drop_copies()

    # Recovery packages.

    def choose_package(self, path: Path) -> VaultRef:
        self._package = path
        return VaultRef.of(path)

    @property
    def package(self) -> Path:
        if self._package is None:
            raise AppError(ErrorCode.NOTHING_CHOSEN)
        return self._package

    def restore(
        self, package: Path, recovery: SecretText, passphrase: SecretText, destination: Path
    ) -> PackageInfo:
        with self._switch(_Reply.OTHER):
            return self.service.restore_recovery(package, recovery, passphrase, destination)

    # Clipboard.

    def copy_field(self, entry_id: str, field: FieldRef) -> Copied:
        """Copy one field of an entry, unless the session ends in between."""
        return self._copy(True, lambda service: service.reveal(entry_id, field))

    def copy_value(self, value: SecretText) -> Copied:
        """Copy a value that the interface supplied. Needs no session."""
        return self._copy(False, lambda _: value)

    def _copy(self, from_vault: bool, read: Callable[[Service], SecretText]) -> Copied:
        epoch = self._epoch
        value = read(self.service)
        seconds = self.settings.clipboard_seconds
        with self._clipboard_lock:
            # Clearing that is still due after an earlier lock must not take
            # this copy instead.
            if self._take_wanted():
                self._clipboard.clear()
            # Locking replaces the epoch before it waits for the clipboard, so
            # a copy that passes this check is cleared by that lock. The
            # service can also lock by itself. If it did so already, the
            # session shows it; if it does so from here on, ``poll`` has the
            # clipboard cleared.
            if epoch is not self._epoch or (from_vault and not self.unlocked):
                raise AppError(ErrorCode.LOCKED)
            try:
                self._clipboard.copy(value.expose(), seconds)
            except UnavailableError:
                raise AppError(ErrorCode.CLIPBOARD) from None
            # The new value took the place of one that could not be cleared.
            self._clear_failed = False
        return Copied(seconds)

    def clear_clipboard(self) -> Cleared:
        with self._clipboard_lock:
            cleared = self._clipboard.clear()
            # The answer shows a failure, so what follows has to resolve it.
            self._clear_failed = cleared is Cleared.FAILED
        if cleared is Cleared.FAILED:
            raise AppError(ErrorCode.CLIPBOARD)
        return cleared

    # Dialogs.

    @contextmanager
    def dialog(self) -> Iterator[None]:
        """Reserve the one native dialog that may be open."""
        if not self._dialog.acquire(blocking=False):
            raise AppError(ErrorCode.DIALOG_OPEN)
        try:
            yield
        finally:
            self._dialog.release()
