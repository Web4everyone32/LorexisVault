"""Authenticated unlock, tamper rejection, and key lifecycle transitions."""

from collections.abc import Callable
from dataclasses import replace

import pytest

from lorexisvault.core import KdfProfile, Staged, UnlockedVault, VaultErrorKind
from lorexisvault.core.vault import open_object
from lorexisvault.crypto import CryptoErrorKind
from lorexisvault.vault_format import FormatError, FormatErrorKind, v1
from lorexisvault.vault_format.v1 import RecordId, RecordRow, VaultSnapshot
from tests.helpers import fails

PASSPHRASE = b"synthetic passphrase one"
OTHER = b"synthetic passphrase two"
PROFILE = KdfProfile.V1_MINIMUM
FORMAT = VaultErrorKind.FORMAT
CONFLICT = VaultErrorKind.CONFLICT
UNLOCK_FAILED = VaultErrorKind.UNLOCK_FAILED
INTEGRITY = VaultErrorKind.INTEGRITY_FAILURE


def add(staged: Staged, contents: bytes) -> Staged:
    return staged.session.insert_record(staged.snapshot, contents)[1]


@pytest.fixture(scope="module")
def ours() -> Staged:
    """A vault with two records."""
    empty = UnlockedVault.create(PASSPHRASE, PROFILE)
    return add(add(empty, b"synthetic alpha"), b"synthetic beta")


@pytest.fixture(scope="module")
def theirs(ours: Staged) -> Staged:
    """The same vault after another program added a third record."""
    return add(ours, b"synthetic gamma")


@pytest.fixture(scope="module")
def foreign() -> Staged:
    """Another vault with the same passphrase."""
    return add(UnlockedVault.create(PASSPHRASE, PROFILE), b"synthetic alpha")


def ids(staged: Staged) -> tuple[RecordId, RecordId]:
    first, second, *_ = (row.record_id for row in staged.snapshot.records)
    return first, second


def flip(data: bytes, offset: int) -> bytes:
    changed = bytearray(data)
    changed[offset] ^= 1
    return bytes(changed)


def with_manifest(snapshot: VaultSnapshot, sealed: bytes) -> VaultSnapshot:
    return replace(snapshot, header=replace(snapshot.header, sealed_manifest=sealed))


def with_row(snapshot: VaultSnapshot, index: int, row: RecordRow) -> VaultSnapshot:
    rows = list(snapshot.records)
    rows[index] = row
    return replace(snapshot, records=tuple(rows))


def with_envelope(snapshot: VaultSnapshot, index: int, envelope: bytes) -> VaultSnapshot:
    return with_row(snapshot, index, replace(snapshot.records[index], envelope=envelope))


def swapped(snapshot: VaultSnapshot) -> VaultSnapshot:
    first, second = snapshot.records[0].envelope, snapshot.records[1].envelope
    return with_envelope(with_envelope(snapshot, 0, second), 1, first)


def read(staged: Staged | tuple[VaultSnapshot, UnlockedVault], record: RecordId) -> bytes:
    snapshot, session = (staged.snapshot, staged.session) if isinstance(staged, Staged) else staged
    with session.read_record(snapshot, record) as contents:
        return bytes(contents.expose_secret())


def contents(session: UnlockedVault, snapshot: VaultSnapshot) -> list[bytes]:
    return sorted(bytes(item.expose_secret()) for _, item in session.read_all(snapshot))


def test_create_unlock_read_and_lock(ours: Staged) -> None:
    session = UnlockedVault.unlock(ours.snapshot, PASSPHRASE)
    first, second = ids(ours)
    assert session.generation == 1
    assert session.record_ids == tuple(sorted((first, second)))
    assert read((ours.snapshot, session), first) == b"synthetic alpha"
    assert read((ours.snapshot, session), second) == b"synthetic beta"
    session.verify_all(ours.snapshot)
    with fails(VaultErrorKind.RECORD_NOT_FOUND):
        session.read_record(ours.snapshot, v1.record_id(b"\xee" * 16))
    session.lock()
    for use in (
        lambda: session.read_record(ours.snapshot, first),
        lambda: session.insert_record(ours.snapshot, b"x"),
        lambda: session.reopen(ours.snapshot),
        session.agent_state_key,
    ):
        with pytest.raises(ValueError, match="wiped"):
            use()


def test_a_discarded_stage_leaves_the_session_usable(ours: Staged) -> None:
    session = UnlockedVault.unlock(ours.snapshot, PASSPHRASE)
    staged = add(Staged(ours.snapshot, session), b"synthetic discarded")
    staged.session.lock()
    session.verify_all(ours.snapshot)


def test_secrets_are_redacted_from_debug_output(ours: Staged) -> None:
    record = ours.session.read_record(ours.snapshot, ids(ours)[0])
    assert repr(record) == "RecordContents([redacted])"
    shown = repr(ours.session)
    assert "key" not in shown
    assert "synthetic" not in shown


@pytest.mark.parametrize("passphrase", [b"", b"a" * 1025, b"synthetic \xff", b"synthetic \xc3"])
def test_passphrase_length_and_encoding_are_bounded(ours: Staged, passphrase: bytes) -> None:
    with fails(VaultErrorKind.INVALID_PASSPHRASE):
        UnlockedVault.create(passphrase, PROFILE)
    with fails(VaultErrorKind.INVALID_PASSPHRASE):
        UnlockedVault.unlock(ours.snapshot, passphrase)


def test_creation_rejects_profiles_outside_v1() -> None:
    with fails(FORMAT, FormatError(FormatErrorKind.INVALID_PARAMETERS)):
        UnlockedVault.create(PASSPHRASE, replace(PROFILE, memory_kib=32_768))


ALTER_SLOT_OR_MANIFEST: dict[str, Callable[[VaultSnapshot], VaultSnapshot]] = {
    "salt": lambda s: replace(s, slot=replace(s.slot, salt=flip(s.slot.salt, 0))),
    "wrapped key": lambda s: replace(
        s, slot=replace(s.slot, wrapped_key=flip(s.slot.wrapped_key, 7))
    ),
    "passes": lambda s: replace(s, slot=replace(s.slot, passes=2)),
    "manifest ciphertext": lambda s: with_manifest(s, flip(s.header.sealed_manifest, -50)),
    "manifest wrapped key": lambda s: with_manifest(s, flip(s.header.sealed_manifest, -1)),
    "vault id": lambda s: replace(s, header=replace(s.header, vault_id=v1.vault_id(b"\x42" * 16))),
}


@pytest.mark.parametrize("name", ALTER_SLOT_OR_MANIFEST)
def test_altered_slot_or_manifest_looks_like_a_wrong_passphrase(ours: Staged, name: str) -> None:
    with fails(UNLOCK_FAILED):
        UnlockedVault.unlock(ALTER_SLOT_OR_MANIFEST[name](ours.snapshot), PASSPHRASE)


def test_a_wrong_passphrase_is_rejected(ours: Staged) -> None:
    with fails(UNLOCK_FAILED):
        UnlockedVault.unlock(ours.snapshot, OTHER)


def test_structural_errors_are_reported_before_derivation(
    ours: Staged, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreachable(*_: object) -> None:
        raise AssertionError("a key was derived")

    monkeypatch.setattr("lorexisvault.core.vault.derive_passphrase_key", unreachable)
    snapshot = ours.snapshot
    manifest = snapshot.header.sealed_manifest
    row = snapshot.records[0]
    for altered, kind in [
        (
            replace(snapshot, slot=replace(snapshot.slot, memory_kib=1 << 30)),
            FormatErrorKind.INVALID_PARAMETERS,
        ),
        (
            with_manifest(snapshot, manifest[:1] + b"\x61" + manifest[2:]),
            FormatErrorKind.UNSUPPORTED_VERSION,
        ),
        (with_manifest(snapshot, manifest[:30]), FormatErrorKind.TRUNCATED),
        (with_row(snapshot, 0, replace(row, generation=2)), FormatErrorKind.INVALID_SNAPSHOT),
        (replace(snapshot, records=(*snapshot.records, row)), FormatErrorKind.INVALID_SNAPSHOT),
    ]:
        with fails(FORMAT, FormatError(kind)):
            UnlockedVault.unlock(altered, PASSPHRASE)


def tampered_rows(ours: Staged, foreign: Staged) -> dict[str, VaultSnapshot]:
    snapshot, foreign_row = ours.snapshot, foreign.snapshot.records[0]
    rows = snapshot.records
    extra = replace(foreign_row, record_id=v1.record_id(b"\x55" * 16))
    return {
        "missing row": replace(snapshot, records=rows[:-1]),
        "swapped envelopes": swapped(snapshot),
        "altered envelope": with_envelope(snapshot, 0, flip(rows[0].envelope, 40)),
        "renamed row": with_row(
            snapshot, 0, replace(rows[0], record_id=v1.record_id(b"\x77" * 16))
        ),
        "extra row": replace(snapshot, records=(*rows, extra)),
        "cross-vault envelope": with_envelope(snapshot, 0, foreign_row.envelope),
    }


def test_manifest_completeness_and_row_substitution_are_rejected(
    ours: Staged, foreign: Staged
) -> None:
    for altered in tampered_rows(ours, foreign).values():
        with fails(INTEGRITY):
            UnlockedVault.unlock(altered, PASSPHRASE)
        with fails(INTEGRITY):
            ours.session.reopen(altered)
    # Row order in storage is irrelevant.
    reordered = replace(ours.snapshot, records=ours.snapshot.records[::-1])
    UnlockedVault.unlock(reordered, PASSPHRASE)
    ours.session.reopen(reordered)


def test_single_record_rollback_is_rejected_but_whole_snapshot_replay_is_not(
    ours: Staged,
) -> None:
    first, _ = ids(ours)
    after = ours.session.put_record(ours.snapshot, first, b"synthetic alpha revised").snapshot
    index = [row.record_id for row in after.records].index(first)
    with fails(INTEGRITY):
        UnlockedVault.unlock(with_row(after, index, ours.snapshot.records[0]), PASSPHRASE)
    # A complete older snapshot still authenticates. Standalone v1 does not
    # assert freshness; see the vault format specification.
    UnlockedVault.unlock(ours.snapshot, PASSPHRASE)


def test_record_updates_use_fresh_content_keys(ours: Staged) -> None:
    first, _ = ids(ours)
    a, b = (ours.session.put_record(ours.snapshot, first, b"same") for _ in range(2))
    assert a.snapshot.records[-1].record_id == b.snapshot.records[-1].record_id == first
    assert a.snapshot.records[-1].envelope != b.snapshot.records[-1].envelope
    assert a.snapshot.header.sealed_manifest != b.snapshot.header.sealed_manifest
    reopened = UnlockedVault.unlock(b.snapshot, PASSPHRASE)
    assert read((b.snapshot, reopened), first) == b"same"


def test_remove_record_updates_the_manifest(ours: Staged) -> None:
    first, second = ids(ours)
    removed = ours.session.remove_record(ours.snapshot, first)
    assert removed.session.record_ids == (second,)
    with fails(VaultErrorKind.RECORD_NOT_FOUND):
        removed.session.put_record(removed.snapshot, first, b"caller-chosen id")
    with fails(VaultErrorKind.RECORD_NOT_FOUND):
        removed.session.remove_record(removed.snapshot, first)
    assert len(UnlockedVault.unlock(removed.snapshot, PASSPHRASE).record_ids) == 1


def test_operations_require_the_authenticated_snapshot(ours: Staged) -> None:
    first, _ = ids(ours)
    session = ours.session
    newer = session.put_record(ours.snapshot, first, b"newer").snapshot
    altered = with_envelope(ours.snapshot, 0, flip(ours.snapshot.records[0].envelope, 40))
    for snapshot in (newer, altered):
        for use in (
            lambda s: session.read_record(s, first),
            lambda s: session.read_all(s),
            lambda s: session.verify_all(s),
            lambda s: session.put_record(s, first, b"lost update"),
            lambda s: session.insert_record(s, b"lost update"),
            lambda s: session.remove_record(s, first),
            lambda s: session.rotate(s, PASSPHRASE),
            lambda s: session.change_passphrase(s, PASSPHRASE, OTHER, PROFILE),
            lambda s: session.rekey_into_new_vault(s, PASSPHRASE, PROFILE),
        ):
            with fails(CONFLICT):
                use(snapshot)
    session.verify_all(ours.snapshot)


def test_passphrase_change_replaces_slot_and_manifest_only(ours: Staged) -> None:
    snapshot, session = ours.snapshot, ours.session
    with fails(UNLOCK_FAILED):
        session.change_passphrase(snapshot, OTHER, OTHER, PROFILE)
    with fails(VaultErrorKind.INVALID_PASSPHRASE):
        session.change_passphrase(snapshot, PASSPHRASE, b"", PROFILE)
    changed = session.change_passphrase(snapshot, PASSPHRASE, OTHER, PROFILE).snapshot
    assert changed.records == snapshot.records
    assert changed.header.vault_id == snapshot.header.vault_id
    assert changed.header.active_generation == snapshot.header.active_generation
    assert changed.slot.salt != snapshot.slot.salt
    assert changed.header.sealed_manifest != snapshot.header.sealed_manifest
    with fails(UNLOCK_FAILED):
        UnlockedVault.unlock(changed, PASSPHRASE)
    reopened = UnlockedVault.unlock(changed, OTHER)
    assert read((changed, reopened), ids(ours)[0]) == b"synthetic alpha"
    # The uncommitted original remains usable with its own passphrase.
    UnlockedVault.unlock(snapshot, PASSPHRASE)
    # A new slot committed without its manifest fails to unlock.
    with fails(UNLOCK_FAILED):
        UnlockedVault.unlock(replace(snapshot, slot=changed.slot), OTHER)


def test_rotation_reencrypts_every_record_at_the_successor_generation(ours: Staged) -> None:
    snapshot = ours.snapshot
    with fails(UNLOCK_FAILED):
        ours.session.rotate(snapshot, OTHER)
    staged = ours.session.rotate(snapshot, PASSPHRASE)
    rotated = staged.snapshot
    assert staged.session.generation == rotated.header.active_generation == 2
    assert rotated.slot.salt == snapshot.slot.salt
    assert rotated.slot.wrapped_key != snapshot.slot.wrapped_key
    assert {row.generation for row in rotated.records} == {2}
    assert not {row.envelope for row in rotated.records} & {
        row.envelope for row in snapshot.records
    }
    reopened = UnlockedVault.unlock(rotated, PASSPHRASE)
    first, second = ids(ours)
    assert read((rotated, reopened), first) == b"synthetic alpha"
    assert read((rotated, reopened), second) == b"synthetic beta"
    # Mixing generation-1 records into the rotated snapshot fails.
    with fails(FORMAT, FormatError(FormatErrorKind.INVALID_SNAPSHOT)):
        UnlockedVault.unlock(with_row(rotated, 0, snapshot.records[0]), PASSPHRASE)
    # The original stays usable until the caller commits the rotation.
    UnlockedVault.unlock(snapshot, PASSPHRASE)


def test_the_last_generation_does_not_wrap(ours: Staged) -> None:
    session = ours.session.reopen(ours.snapshot)
    session._generation = v1.MAX_GENERATION
    header = replace(ours.snapshot.header, active_generation=v1.MAX_GENERATION)
    session._entries = {}
    with fails(VaultErrorKind.GENERATION_EXHAUSTED):
        session.rotate(replace(ours.snapshot, header=header, records=()), PASSPHRASE)


def test_rekey_creates_an_independent_vault_with_the_same_records(ours: Staged) -> None:
    snapshot = ours.snapshot
    with fails(UNLOCK_FAILED):
        ours.session.rekey_into_new_vault(snapshot, OTHER, PROFILE)
    staged = ours.session.rekey_into_new_vault(snapshot, PASSPHRASE, PROFILE)
    fresh = staged.snapshot
    assert fresh.header.vault_id != snapshot.header.vault_id
    assert fresh.header.active_generation == 1
    assert fresh.slot.salt != snapshot.slot.salt
    # The new vault shares no record identifier with the source.
    old, new = ({row.record_id for row in s.records} for s in (snapshot, fresh))
    assert len(new) == len(staged.session.record_ids) == 2
    assert not old & new
    # Row i of the new vault holds the contents of source row i.
    reopened = UnlockedVault.unlock(fresh, PASSPHRASE)
    for source, target in zip(snapshot.records, fresh.records, strict=True):
        assert read((fresh, reopened), target.record_id) == read(ours, source.record_id)
    assert contents(reopened, fresh) == [b"synthetic alpha", b"synthetic beta"]
    with fails(VaultErrorKind.RECORD_NOT_FOUND):
        reopened.read_record(fresh, ids(ours)[0])
    # Source records do not authenticate in the new vault, even under the
    # identifier the new vault expects.
    with fails(INTEGRITY):
        UnlockedVault.unlock(with_envelope(fresh, 0, snapshot.records[0].envelope), PASSPHRASE)


def test_agent_state_keys_follow_the_vault_and_its_generation(
    ours: Staged, theirs: Staged, foreign: Staged
) -> None:
    def key(session: UnlockedVault) -> bytes:
        return bytes(session.agent_state_key().expose_secret())

    # The same for every unlock, whatever else changes in the vault.
    expected = key(ours.session)
    assert key(UnlockedVault.unlock(theirs.snapshot, PASSPHRASE)) == expected
    # Another after rotation and for another vault.
    rotated = ours.session.rotate(ours.snapshot, PASSPHRASE)
    assert len({expected, key(rotated.session), key(foreign.session)}) == 3
    # It does not open the vault's own objects.
    header = ours.snapshot.header
    context = v1.manifest_context(header.vault_id, header.active_generation, ours.snapshot.slot)
    with fails(CryptoErrorKind.AUTHENTICATION_FAILED):
        open_object(ours.session.agent_state_key(), context, header.sealed_manifest)


def test_reopens_rows_written_by_another_holder_of_the_key(ours: Staged, theirs: Staged) -> None:
    with fails(CONFLICT):
        ours.session.read_all(theirs.snapshot)
    reopened = ours.session.reopen(theirs.snapshot)
    assert contents(reopened, theirs.snapshot) == [
        b"synthetic alpha",
        b"synthetic beta",
        b"synthetic gamma",
    ]
    # The reopened state can write, and its writes unlock normally.
    following = add(Staged(theirs.snapshot, reopened), b"synthetic delta")
    fresh = UnlockedVault.unlock(following.snapshot, PASSPHRASE)
    assert len(contents(fresh, following.snapshot)) == 4


def test_an_altered_manifest_does_not_reopen(ours: Staged, theirs: Staged) -> None:
    # Another authentic manifest of the same key does not match these rows.
    with fails(INTEGRITY):
        ours.session.reopen(with_manifest(theirs.snapshot, ours.snapshot.header.sealed_manifest))
    sealed = theirs.snapshot.header.sealed_manifest
    with fails(UNLOCK_FAILED):
        ours.session.reopen(with_manifest(theirs.snapshot, flip(sealed, len(sealed) // 2)))


def test_another_vault_generation_or_passphrase_is_a_conflict(
    ours: Staged, foreign: Staged
) -> None:
    rotated = ours.session.rotate(ours.snapshot, PASSPHRASE).snapshot
    changed = ours.session.change_passphrase(ours.snapshot, PASSPHRASE, OTHER, PROFILE).snapshot
    for snapshot in (foreign.snapshot, rotated, changed):
        with fails(CONFLICT):
            ours.session.reopen(snapshot)
    # Relabelling the generation or restoring the old slot does not help.
    relabelled = VaultSnapshot(
        replace(rotated.header, active_generation=1),
        ours.snapshot.slot,
        tuple(replace(row, generation=1) for row in rotated.records),
    )
    for snapshot in (relabelled, replace(changed, slot=ours.snapshot.slot)):
        with fails(UNLOCK_FAILED):
            ours.session.reopen(snapshot)


def test_an_older_snapshot_of_the_same_key_and_slot_reopens(ours: Staged, theirs: Staged) -> None:
    reopened = theirs.session.reopen(ours.snapshot)
    assert len(contents(reopened, ours.snapshot)) == 2


def test_read_all_matches_read_record(theirs: Staged) -> None:
    everything = theirs.session.read_all(theirs.snapshot)
    assert len(everything) == len(theirs.session.record_ids) == 3
    for record, item in everything:
        assert item.expose_secret() == read(theirs, record)
