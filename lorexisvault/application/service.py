"""The service: sessions, vault operations, and settings.

Locking
-------
There are three locks, always taken in this order, and each may be skipped:

1. ``_ops`` serializes everything that uses the open vault's file: creating,
   unlocking, every change, backup, and export. It may be held for seconds.
2. ``_config_lock`` serializes writes to the configuration directory.
3. ``_state_lock`` guards the session and the settings in memory. It is never
   held during key derivation, decryption, or file access.

:meth:`Service.lock`, :meth:`Service.session`, :meth:`Service.poll`,
:meth:`Service.touch`, and :meth:`Service.settings` take only the last, so
they never wait for an operation. Selecting and closing a vault do not take
``_ops`` either.

An operation works on its own :class:`Open`, which names its file, and
installs a new session only if the epoch is still the one it started under.
"""

import os
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Protocol

from lorexisvault.core import KdfProfile, Staged, UnlockedVault, VaultError
from lorexisvault.entries import Entry
from lorexisvault.generator import PasswordClasses, generate_password
from lorexisvault.recovery import export_vault, restore_vault, verify_package
from lorexisvault.storage import (
    StorageError,
    StorageErrorKind,
    VaultStore,
    has_reserved_suffix,
)

from . import entries
from .entries import Open
from .errors import AppError, ErrorCode, invalid, translated
from .model import (
    EntryDetail,
    EntryDraft,
    EntryList,
    FieldRef,
    GeneratorOptions,
    ListQuery,
    LockReason,
    Overview,
    PackageInfo,
    SecretText,
    SessionPhase,
    SessionView,
    Settings,
    VaultRef,
)
from .settings import ConfigDir, validate

_MIN_NEW_PASSPHRASE_CHARS = 12
_MAX_PASSPHRASE_BYTES = 1024


class Clock(Protocol):
    """Time for idle locking, in seconds. Tests supply their own."""

    def monotonic(self) -> float:
        """Time since an arbitrary fixed point, which may stop during sleep."""

    def wall(self) -> float:
        """Civil time since the Unix epoch, which counts sleep but may be
        changed by the user."""


class SystemClock:
    """The operating system's clocks."""

    def monotonic(self) -> float:
        return time.monotonic()

    def wall(self) -> float:
        return time.time()


class _Idle:
    """Time since the last activity, added up over the steps between readings.

    Each step counts as the larger of the two clocks' advances, so a wall
    clock that is set back neither lowers the total nor hides a later sleep.
    """

    def __init__(self, clock: Clock) -> None:
        self._monotonic, self._wall = clock.monotonic(), clock.wall()
        self.elapsed = 0.0
        self.awake = 0.0
        """The part the monotonic clock saw."""

    def advance(self, clock: Clock) -> None:
        monotonic, wall = clock.monotonic(), clock.wall()
        awake = max(monotonic - self._monotonic, 0.0)
        self.awake += awake
        self.elapsed += max(awake, wall - self._wall)
        self._monotonic, self._wall = monotonic, wall


class _State:
    """The part of the service that one short-lived lock guards."""

    def __init__(self, selected: Path | None, settings: Settings, clock: Clock) -> None:
        self.epoch = 0
        """Changes whenever a session ends or must not begin: on lock, idle
        lock, and every change of vault. Work that started under another epoch
        must not install a session."""
        self.selection = 0
        """Changes when another vault is selected or the vault is closed."""
        self.selected = selected
        self.open: Open | None = None
        self.settings = settings
        self.unreported: LockReason | None = None
        """A lock nobody asked for that :meth:`Service.poll` has not reported."""
        self._clock = clock
        self._idle = _Idle(clock)

    def end(self) -> bool:
        """End the session and refuse one that is being opened."""
        self.epoch += 1
        ended, self.open = self.open is not None, None
        return ended

    def select(self, path: Path | None) -> None:
        """Select another vault, or none, locked."""
        self.selection += 1
        self.selected = path
        self.unreported = None
        self.end()

    def begin(self, opened: Open) -> None:
        """Install the session of the selected vault."""
        self.touch()
        self.unreported = None
        self.open = opened

    def expire(self) -> None:
        """End the session if the idle limit has passed."""
        if self.open is None:
            return
        self._idle.advance(self._clock)
        limit = 60 * self.settings.auto_lock_minutes
        if self._idle.elapsed >= limit:
            idle = self._idle.awake >= limit
            self.unreported = LockReason.IDLE if idle else LockReason.SLEEP
            self.end()

    def touch(self) -> None:
        self._idle = _Idle(self._clock)

    def view(self) -> SessionView:
        if self.selected is None:
            return SessionView(SessionPhase.NO_VAULT, None)
        phase = SessionPhase.UNLOCKED if self.open else SessionPhase.LOCKED
        return SessionView(phase, VaultRef.of(self.selected))


class Service:
    """One application instance: at most one vault, locked or unlocked.

    Every method may be called from any thread. Methods that derive a key take
    about a second; :meth:`lock`, :meth:`session`, and :meth:`poll` never wait
    for them. Failures raise :class:`AppError`.

    An operation that needs an open vault raises ``LOCKED`` when there is
    none. If the session ends while a value is being read, the value is
    withheld and the result is also ``LOCKED``. If it ends while a change is
    being written, the change completes and is reported as done.

    After ``CONFLICT`` the session is usually still open on the reloaded
    vault, but it is locked if the passphrase or the vault key was changed
    elsewhere. :meth:`poll` then reports :attr:`LockReason.CHANGED`.
    """

    def __init__(
        self,
        config_dir: Path,
        clock: Clock | None = None,
        profile: KdfProfile = KdfProfile.V1_DEFAULT,
    ) -> None:
        """Load the settings and the last vault's location.

        Invalid or missing settings fall back to the defaults. ``profile`` is
        for the passphrase slots of new vaults.
        """
        self._clock = clock or SystemClock()
        self._profile = profile
        self._config = ConfigDir(config_dir)
        self._ops = threading.Lock()
        self._config_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._state = _State(
            self._config.load_last_vault(), self._config.load_settings(), self._clock
        )

    # ----- Session ---------------------------------------------------------

    def session(self) -> SessionView:
        with self._current_state() as state:
            return state.view()

    @translated()
    def create_vault(self, path: Path, passphrase: SecretText) -> SessionView:
        """Create an empty vault at ``path``, select it, and unlock it.

        The new passphrase must have 12 characters to 1024 bytes. Missing
        parent directories are created. If :meth:`lock` is called meanwhile,
        the new vault is selected but locked. If another vault is selected
        meanwhile, that choice stands and only the file is created.
        """
        _check_new_passphrase(passphrase)
        path = path.absolute()
        with self._current_state() as state:
            state.touch()
            epoch, selection = state.epoch, state.selection
        with self._ops:
            _refuse_existing(path)
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                raise AppError(ErrorCode.IO) from None
            staged = UnlockedVault.create(passphrase.utf8(), self._profile)
            VaultStore.create(path, staged.snapshot).close()
            opened = Open(path, staged.session, staged.snapshot)
            with self._current_state() as state:
                if state.selection != selection:
                    return state.view()
                uninterrupted = state.epoch == epoch
                state.select(path)
                if uninterrupted:
                    state.begin(opened)
                view = state.view()
            self._remember_vault()
            return view

    @translated()
    def select_vault(self, path: Path) -> SessionView:
        """Select an existing vault, locking the current one.

        Checks that the file is a supported vault; if it is not, nothing
        changes. Selecting the open vault locks it.
        """
        path = path.absolute()
        with VaultStore.open(path) as store:
            store.load()
        with self._current_state() as state:
            state.select(path)
            view = state.view()
        self._remember_vault()
        return view

    def close_vault(self) -> SessionView:
        """Lock and return to the welcome screen.

        The file is not touched, and it is offered again at the next start.
        """
        with self._current_state() as state:
            state.select(None)
            return state.view()

    @translated()
    def unlock(self, passphrase: SecretText) -> SessionView:
        """Open the selected vault.

        If it is locked, closed, or replaced by another selection meanwhile,
        the new session is discarded and the view shows the current state.
        """
        with self._current_state() as state:
            path, epoch = state.selected, state.epoch
        if path is None:
            raise AppError(ErrorCode.NOTHING_CHOSEN)
        with self._ops:
            with self._current_state() as state:
                if state.epoch != epoch:
                    return state.view()
            with VaultStore.open(path) as store:
                snapshot = store.load()
            opened = Open(path, UnlockedVault.unlock(snapshot, passphrase.utf8()), snapshot)
            with self._current_state() as state:
                if state.epoch == epoch:
                    state.begin(opened)
                return state.view()

    def lock(self) -> bool:
        """End the session, and return whether there was one.

        An unlock that is still running is discarded; a save that is still
        running completes.
        """
        # Without the idle check, because this lock is the user's.
        with self._state_lock:
            return self._state.end()

    def touch(self) -> None:
        """Record user activity, restarting the idle timer.

        A session that has already passed its limit is not revived.
        """
        with self._current_state() as state:
            state.touch()

    def poll(self) -> LockReason | None:
        """Lock if the idle limit has passed. Call about once a second.

        Each lock that the user did not ask for is reported once, including
        one that another call made: after the idle limit, or because another
        program changed the vault's passphrase or key.
        """
        with self._current_state() as state:
            reason, state.unreported = state.unreported, None
            return reason

    # ----- Entries ---------------------------------------------------------

    def list(self, query: ListQuery) -> EntryList:
        return self._read(lambda opened: entries.list_entries(opened, query))

    def overview(self) -> Overview:
        return self._read(entries.overview)

    def entry(self, entry_id: str) -> EntryDetail:
        record_id = entries.parse_id(entry_id)
        return self._read(lambda opened: entries.detail(record_id, opened.read(record_id)))

    def reveal(self, entry_id: str, field: FieldRef) -> SecretText:
        """Return one field for display or for the clipboard.

        An empty field is an empty value; a custom field or history item that
        does not exist is ``NOT_FOUND``. A history position read from an
        earlier revision of the entry is a ``CONFLICT``.
        """
        record_id = entries.parse_id(entry_id)
        return self._read(lambda opened: entries.reveal(record_id, opened.read(record_id), field))

    @translated()
    def save(self, draft: EntryDraft) -> EntryDetail:
        """Create or update an entry.

        A revision that is no longer current is a ``CONFLICT``, as is a change
        by another program.

        A replaced password joins the history. The oldest former passwords are
        dropped if there are too many or the entry would be too large. If the
        replaced password does not fit even alone, it and the whole history
        are dropped, and :attr:`EntryDetail.history_dropped` is set.
        """
        record_id = None if draft.id is None else entries.parse_id(draft.id)
        with self._exclusive() as (opened, epoch):
            stored = None
            if record_id is not None:
                if draft.revision is None:
                    raise invalid("revision")
                stored = opened.read(record_id)
                if entries.revision(record_id, stored) != draft.revision:
                    raise AppError(ErrorCode.CONFLICT)
            entry, dropped = entries.apply(draft, stored, self._now())
            record_id, staged = opened.stage(record_id, entry)
            detail = entries.detail(record_id, entry, history_dropped=dropped)
            self._commit(opened, epoch, staged)
            return detail

    def set_favorite(self, entry_id: str, favorite: bool) -> EntryDetail:
        def change(entry: Entry, _: int) -> bool:
            changed, entry.favorite = entry.favorite != favorite, favorite
            return changed

        return self._edit(entry_id, change)

    def trash(self, entry_id: str) -> None:
        def change(entry: Entry, now: int) -> bool:
            changed = not entry.is_trashed
            entry.trash(now)
            return changed

        self._edit(entry_id, change)

    def untrash(self, entry_id: str) -> EntryDetail:
        def change(entry: Entry, _: int) -> bool:
            changed = entry.is_trashed
            entry.restore()
            return changed

        return self._edit(entry_id, change)

    def clear_history(self, entry_id: str) -> EntryDetail:
        """Delete every former password of an entry. Earlier backups keep them."""

        def change(entry: Entry, _: int) -> bool:
            changed = bool(entry.password_history)
            entry.clear_password_history()
            return changed

        return self._edit(entry_id, change)

    @translated()
    def purge(self, entry_id: str) -> None:
        """Permanently delete an entry that is in the trash."""
        record_id = entries.parse_id(entry_id)
        with self._exclusive() as (opened, epoch):
            if not opened.read(record_id).is_trashed:
                raise AppError(ErrorCode.NOT_FOUND)
            self._commit(opened, epoch, opened.vault.remove_record(opened.snapshot, record_id))

    @translated()
    def empty_trash(self) -> int:
        """Permanently delete everything in the trash and return the count."""
        with self._exclusive() as (opened, epoch):
            trashed = [key for key, entry in opened.entries() if entry.is_trashed]
            # Chain the removals, so one commit deletes all of them or none.
            staged = Staged(opened.snapshot, opened.vault)
            for record_id in trashed:
                staged = staged.session.remove_record(staged.snapshot, record_id)
            if trashed:
                self._commit(opened, epoch, staged)
            return len(trashed)

    @translated()
    def generate(self, options: GeneratorOptions) -> SecretText:
        """Generate a password. Needs no session."""
        classes = PasswordClasses(
            options.lowercase, options.uppercase, options.digits, options.symbols
        )
        return SecretText(generate_password(options.length, classes))

    # ----- Keys, backup, and recovery --------------------------------------

    @translated()
    def change_passphrase(self, current: SecretText, new: SecretText) -> None:
        """Replace the passphrase. The new one has the same limits as in
        :meth:`create_vault`."""
        _check_new_passphrase(new)
        with self._exclusive() as (opened, epoch):
            staged = opened.vault.change_passphrase(
                opened.snapshot, current.utf8(), new.utf8(), self._profile
            )
            self._commit(opened, epoch, staged)

    @translated()
    def rotate_key(self, passphrase: SecretText) -> None:
        """Replace the vault key and re-encrypt every entry under the new one."""
        with self._exclusive() as (opened, epoch):
            self._commit(opened, epoch, opened.vault.rotate(opened.snapshot, passphrase.utf8()))

    @translated()
    def back_up(self, destination: Path, passphrase: SecretText) -> PackageInfo:
        """Write an encrypted copy of the vault, then verify it by unlocking it.

        A copy that fails verification is removed. The copy is of the file as
        it is now, including changes by other programs. The passphrase is
        checked before anything is written.
        """
        destination = destination.absolute()
        _refuse_existing(destination)
        with self._exclusive() as (opened, _), VaultStore.open(opened.path) as store:
            _verify_vault(store, passphrase)
            # The store refuses an existing destination, so after a success
            # the file is this call's to remove.
            store.backup_to(destination)
            try:
                with VaultStore.open_untrusted_snapshot(destination) as copy:
                    records = _verify_vault(copy, passphrase)
            except BaseException:
                destination.unlink(missing_ok=True)
                raise
            return PackageInfo(VaultRef.of(destination), records)

    @translated()
    def export_recovery(
        self, destination: Path, passphrase: SecretText, recovery: SecretText
    ) -> PackageInfo:
        """Write a recovery package for the open vault.

        The recovery passphrase is new, so it has the same limits as in
        :meth:`create_vault`.
        """
        _check_new_passphrase(recovery)
        destination = destination.absolute()
        with self._exclusive() as (opened, _):
            summary = export_vault(opened.path, passphrase.utf8(), recovery.utf8(), destination)
            return PackageInfo(VaultRef.of(destination), summary.records)

    @translated()
    def verify_recovery(
        self, package: Path, recovery: SecretText, passphrase: SecretText
    ) -> PackageInfo:
        """Check that a package opens with both passphrases. Needs no session."""
        package = package.absolute()
        summary = verify_package(package, recovery.utf8(), passphrase.utf8())
        return PackageInfo(VaultRef.of(package), summary.records)

    @translated()
    def restore_recovery(
        self, package: Path, recovery: SecretText, passphrase: SecretText, destination: Path
    ) -> PackageInfo:
        """Restore a package as a new vault, then select it, locked.

        If another vault is selected meanwhile, that choice stands.
        """
        package, destination = package.absolute(), destination.absolute()
        with self._current_state() as state:
            selection = state.selection
        # Touches no open vault, so it does not hold ``_ops``.
        summary = restore_vault(
            package, recovery.utf8(), passphrase.utf8(), destination, self._profile
        )
        with self._current_state() as state:
            selected = state.selection == selection
            if selected:
                state.select(destination)
        if selected:
            self._remember_vault()
        return PackageInfo(VaultRef.of(destination), summary.records)

    # ----- Settings --------------------------------------------------------

    def settings(self) -> Settings:
        with self._current_state() as state:
            return state.settings

    def set_settings(self, settings: Settings) -> Settings:
        """Validate, store, and apply settings.

        Nothing is applied if they cannot be stored.
        """
        validate(settings)
        with self._config_lock:
            self._config.store_settings(settings)
            with self._current_state() as state:
                state.settings = settings
        return settings

    # ----- Internals -------------------------------------------------------

    @contextmanager
    def _current_state(self) -> Iterator[_State]:
        """Hold the state, after ending a session that passed its idle limit.

        Every access but :meth:`lock` goes through here, so an expired session
        is never used, whoever comes first.
        """
        with self._state_lock:
            self._state.expire()
            yield self._state

    def _current(self) -> tuple[Open, int]:
        with self._current_state() as state:
            if state.open is None:
                raise AppError(ErrorCode.LOCKED)
            return state.open, state.epoch

    @translated()
    def _read[T](self, read: Callable[[Open], T]) -> T:
        """Read from the open vault, withholding the result if the session
        ended."""
        opened, epoch = self._current()
        try:
            return read(opened)
        finally:
            with self._current_state() as state:
                ended = state.epoch != epoch
            if ended:
                raise AppError(ErrorCode.LOCKED) from None

    @contextmanager
    def _exclusive(self) -> Iterator[tuple[Open, int]]:
        """Wait for other operations, then take the current session.

        A call made under an earlier session does not continue in a later one.
        """
        _, asked = self._current()
        with self._ops:
            opened, epoch = self._current()
            if epoch != asked:
                raise AppError(ErrorCode.LOCKED)
            yield opened, epoch

    @translated()
    def _edit(self, entry_id: str, change: Callable[[Entry, int], bool]) -> EntryDetail:
        """Change one entry. ``change`` returns whether it changed anything;
        if not, nothing is written."""
        record_id = entries.parse_id(entry_id)
        with self._exclusive() as (opened, epoch):
            entry, now = opened.read(record_id), self._now()
            if not change(entry, now):
                return entries.detail(record_id, entry)
            entries.stamp(entry, now)
            _, staged = opened.stage(record_id, entry)
            detail = entries.detail(record_id, entry)
            self._commit(opened, epoch, staged)
            return detail

    def _commit(self, opened: Open, epoch: int, staged: Staged) -> None:
        """Write a staged change, then install its rows and session together."""
        with VaultStore.open(opened.path) as store:
            try:
                store.commit(opened.snapshot, staged.snapshot)
            except StorageError as error:
                if error.kind is StorageErrorKind.CONFLICT:
                    self._replace(epoch, _reloaded(opened, store))
                raise
        self._replace(epoch, Open(opened.path, staged.session, staged.snapshot))

    def _replace(self, epoch: int, following: Open | None) -> None:
        """Replace the session that was current at ``epoch``, or end it for
        ``None``. If it has ended since, the replacement is dropped."""
        with self._current_state() as state:
            if state.epoch != epoch:
                return
            if following is None:
                state.unreported = LockReason.CHANGED
                state.end()
            else:
                state.open = following

    def _remember_vault(self) -> None:
        """Record the selected vault for the next start.

        A failure is ignored: the vault is open, and only the convenience is
        lost.
        """
        with self._config_lock:
            # Read under the lock, so the last write names the last selection.
            with self._current_state() as state:
                path = state.selected
            if path is not None:
                try:
                    self._config.store_last_vault(path)
                except AppError:
                    return

    def _now(self) -> int:
        return max(int(self._clock.wall()), 0)


def _reloaded(opened: Open, store: VaultStore) -> Open | None:
    """After another program changed the vault, continue on its rows if the
    held key opens them."""
    try:
        snapshot = store.load()
        return Open(opened.path, opened.vault.reopen(snapshot), snapshot)
    except (StorageError, VaultError):
        return None


def _check_new_passphrase(passphrase: SecretText) -> None:
    if (
        len(passphrase.expose()) < _MIN_NEW_PASSPHRASE_CHARS
        or not 0 < len(passphrase.utf8()) <= _MAX_PASSPHRASE_BYTES
    ):
        raise AppError(ErrorCode.WEAK_PASSPHRASE)


def _refuse_existing(path: Path) -> None:
    """Refuse a new file early, before a key is derived. The storage layer
    checks again when it creates the file."""
    if has_reserved_suffix(path):
        raise StorageError(StorageErrorKind.RESERVED_NAME)
    if os.path.lexists(path):
        raise AppError(ErrorCode.ALREADY_EXISTS)


def _verify_vault(store: VaultStore, passphrase: SecretText) -> int:
    """Unlock a stored vault, authenticate every record, and count them."""
    snapshot = store.load()
    vault = UnlockedVault.unlock(snapshot, passphrase.utf8())
    try:
        vault.verify_all(snapshot)
    finally:
        vault.lock()
    return len(snapshot.records)
