"""Changes to the vault file by another program while a session is open."""

from dataclasses import replace

from lorexisvault.application import ErrorCode, LockReason, SessionPhase
from lorexisvault.core import KdfProfile, Staged, UnlockedVault
from lorexisvault.entries import Entry
from lorexisvault.storage import VaultStore
from lorexisvault.vault_format.v1 import VaultSnapshot

from .app import NEXT, PASSPHRASE, START, App, app, edit, empty, login, refused

__all__ = ["app", "empty"]


def conflicts_and_locks(app: App) -> None:
    with refused(ErrorCode.CONFLICT):
        app.service.save(login("ours"))
    assert app.service.session().phase is SessionPhase.LOCKED
    # Reported once, so that the window can clear the clipboard.
    assert app.service.poll() is LockReason.CHANGED
    assert app.service.poll() is None


def test_an_external_change_is_a_conflict_and_is_reloaded(app: App) -> None:
    one = app.add(login("one"))
    app.add_elsewhere("theirs")
    draft = replace(edit(one), title="ours")
    with refused(ErrorCode.CONFLICT):
        app.service.save(draft)
    # The session continues on the reloaded rows; the edit was not applied.
    assert app.service.session().phase is SessionPhase.UNLOCKED
    assert app.titles() == ["one", "theirs"]
    # The entry itself did not change, so the user can repeat the edit.
    app.service.save(draft)
    assert app.titles() == ["ours", "theirs"]
    app.service.lock()
    app.unlock()
    assert app.titles() == ["ours", "theirs"]


def test_an_entry_changed_elsewhere_makes_the_old_revision_stale(app: App) -> None:
    one = app.add(login("one"))

    def change(vault: UnlockedVault, snapshot: VaultSnapshot) -> Staged:
        entry = Entry("theirs", START)
        entry.username = "synthetic-other"
        return vault.put_record(snapshot, vault.record_ids[0], entry.encode())

    app.elsewhere(change)
    for _ in range(2):
        # First the file, then the revision, is out of date.
        with refused(ErrorCode.CONFLICT):
            app.service.save(edit(one))
    assert app.titles() == ["theirs"]


def test_a_passphrase_changed_elsewhere_locks(app: App) -> None:
    app.elsewhere(
        lambda vault, snapshot: vault.change_passphrase(
            snapshot, PASSPHRASE.encode(), NEXT.encode(), KdfProfile.V1_MINIMUM
        )
    )
    conflicts_and_locks(app)
    with refused(ErrorCode.WRONG_PASSPHRASE):
        app.unlock()
    app.unlock(NEXT)
    assert app.titles() == []


def test_a_key_rotated_elsewhere_locks(app: App) -> None:
    app.elsewhere(lambda vault, snapshot: vault.rotate(snapshot, PASSPHRASE.encode()))
    conflicts_and_locks(app)


def test_a_replaced_file_is_not_overwritten(app: App) -> None:
    app.vault.unlink()
    other = UnlockedVault.create(PASSPHRASE.encode(), KdfProfile.V1_MINIMUM)
    VaultStore.create(app.vault, other.snapshot).close()
    conflicts_and_locks(app)
    app.unlock()
    assert app.titles() == []


def test_a_missing_file_is_an_io_error(app: App) -> None:
    app.vault.unlink()
    with refused(ErrorCode.IO):
        app.service.save(login("ours"))
    assert not app.vault.exists()
