"""The sealed agent state: persistence, denial on failure, and races."""

import subprocess
import sys
from collections import Counter
from collections.abc import Callable
from dataclasses import replace
from functools import partial
from pathlib import Path

import pytest

from lorexisvault.authorization.model import (
    Allow,
    ApprovalRequired,
    ApprovalState,
    Capability,
    Constraints,
    DeniedError,
    Deny,
    Limits,
    ReasonCode,
)
from lorexisvault.authorization.policy import AdminError, AdminErrorKind, Policy
from lorexisvault.authorization.store import (
    AdminStore,
    AgentStore,
    AgentStoreError,
    AgentStoreErrorKind,
    request_disable,
)
from lorexisvault.authorization.text import ApprovalId, EntryRef, GrantId
from lorexisvault.core import KdfProfile, UnlockedVault
from lorexisvault.crypto import SecretKey
from lorexisvault.storage import AgentStateFile, StorageError, StorageErrorKind
from lorexisvault.vault_format import v1
from tests.helpers import RUST, fails, rust_manifest

from .agents import (
    AGENT,
    DESCRIPTION,
    DIGEST,
    STATUS,
    T0,
    TRASH,
    VAULT,
    Hand,
    admin_store,
    begin,
    grant,
    hour,
    key,
    server,
)

E, R = AgentStoreErrorKind, ReasonCode
MISSING = StorageError(StorageErrorKind.NOT_FOUND)
STATUS_CAPABILITY = Capability.VAULT_STATUS


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "agents.lvagent"


def denial(store: AgentStore) -> ReasonCode | None:
    decision = store.decide(STATUS).decision
    return decision.reason if isinstance(decision, Deny) else None


def ask(store: AgentStore) -> ApprovalId:
    decision = store.decide(TRASH).decision
    assert isinstance(decision, ApprovalRequired)
    return decision.approval


def allowing(admin: AdminStore, **constraints: object) -> GrantId:
    return grant(admin, STATUS_CAPABILITY, hour(**constraints))


def asking(admin: AdminStore) -> GrantId:
    return grant(admin, Capability.ENTRIES_TRASH, hour(requires_approval=True))


def look[T](admin: AdminStore, read: Callable[[Policy], T]) -> T:
    return admin.update(lambda policy, _: read(policy))


def unknown_grant(policy: Policy, _: int) -> None:
    policy.revoke_grant(GrantId(99))


def test_decisions_persist_across_stores(path: Path) -> None:
    limits = Limits(max_result_items=7)
    admin = admin_store(path, limits)
    allowing(admin, max_uses=2)
    first, second = server(path), server(path, Hand(2))
    assert first.limits == limits, "limits come from the file"
    outcome = first.decide(STATUS)
    assert isinstance(outcome.decision, Allow)
    assert outcome.grant
    assert outcome.grant.id == 1
    call = outcome.decision.call
    first.revalidate(call)
    with fails(R.CALL_UNKNOWN):
        second.revalidate(call)
    other = begin(second)
    assert denial(first) is R.USES_EXHAUSTED
    first.finish_call(call)
    second.finish_call(other)
    assert look(admin, lambda p: (p.in_flight(AGENT), p.grants[0].uses)) == (0, 2)


def test_approval_goes_through_the_administrator_store(path: Path) -> None:
    admin = admin_store(path)
    asking(admin)
    store = server(path)
    shown = ask(store)

    def approve(policy: Policy, now: int) -> None:
        (record,) = policy.approvals
        assert (record.description.value, record.state) == (DESCRIPTION, ApprovalState.PENDING)
        policy.approve(shown, DIGEST, now)

    admin.update(approve)
    assert isinstance(store.decide(TRASH).decision, Allow)
    ask(store)


def test_a_refused_change_stores_none_of_its_steps(path: Path) -> None:
    admin = admin_store(path)
    first = allowing(admin)

    def change(policy: Policy, now: int) -> None:
        policy.set_kill_switch(True)
        policy.revoke_grant(first)
        unknown_grant(policy, now)

    with pytest.raises(AgentStoreError) as caught:
        admin.update(change)
    refused = AdminError(AdminErrorKind.UNKNOWN_GRANT)
    assert caught.value == AgentStoreError(E.ADMIN, refused)
    assert str(caught.value) == "unknown grant"
    assert look(admin, lambda p: (p.kill_switch, p.grants[0].revoked)) == (False, False)


def test_denials_move_the_stored_clock(path: Path) -> None:
    hand = Hand()
    admin = admin_store(path, clock=hand)
    allowing(admin)
    # Expired, as seen by one store; then the clock goes back for another.
    for offset in (3_600_000, 5):
        hand.offset = offset
        assert denial(server(path, hand)) is R.GRANT_EXPIRED
    # Even a refused change leaves the clock where it was seen.
    hand.offset = 4_000_000
    with fails(E.ADMIN):
        admin.update(unknown_grant)
    hand.offset = 5
    assert look(admin, lambda p: p.clock) == T0 + 4_000_000
    admin.update(lambda policy, now: policy.reset_clock(now))
    assert denial(server(path, hand)) is None


def test_disabling_needs_no_key_and_interrupts_calls(path: Path) -> None:
    admin = admin_store(path)
    allowing(admin)
    asking(admin)
    store = server(path)
    first = begin(store)
    ask(store)
    request_disable(path)
    with fails(R.KILL_SWITCH_ENGAGED):
        store.revalidate(first)
    assert denial(store) is R.KILL_SWITCH_ENGAGED

    def enable(policy: Policy, _: int) -> None:
        assert policy.kill_switch, "the request is applied first"
        assert policy.approvals == []
        policy.set_kill_switch(False)

    admin.update(enable)
    # Requested and cleared again before the server looks: still interrupted.
    second = begin(store)
    request_disable(path)
    admin.update(enable)
    for call in (first, second):
        with fails(R.CALL_INTERRUPTED):
            store.revalidate(call)
        store.finish_call(call)


def test_a_disable_request_survives_a_refused_change(path: Path) -> None:
    admin = admin_store(path)
    request_disable(path)

    def change(policy: Policy, now: int) -> None:
        policy.set_kill_switch(False)
        unknown_grant(policy, now)

    with fails(E.ADMIN):
        admin.update(change)
    assert look(admin, lambda p: p.kill_switch)


def test_a_call_past_its_lease_reports_a_timeout(path: Path) -> None:
    hand = Hand()
    allowing(admin_store(path, clock=hand))
    store = server(path, hand)
    call = begin(store)
    hand.offset = 9_999
    store.revalidate(call)
    hand.offset = 10_000
    for _ in range(2):
        with pytest.raises(DeniedError, match=r"^limit_exceeded$") as caught:
            store.revalidate(call)
        assert caught.value.kind is R.CALL_EXPIRED
    store.finish_call(call)


def test_wrong_keys_vaults_and_altered_bytes_are_denied(path: Path) -> None:
    allowing(admin_store(path))
    store = server(path)
    with fails(E.UNAUTHENTICATED):
        AgentStore(path, VAULT, SecretKey(b"\x43" * 32), AGENT)
    with fails(E.WRONG_VAULT):
        AgentStore(path, v1.vault_id(b"\x12" * 16), key(), AGENT)
    file = AgentStateFile(path)
    row = file.update(lambda row: (None, row))
    for index in range(0, len(row.sealed_state), 29):
        altered = bytearray(row.sealed_state)
        altered[index] ^= 0x10
        file.update(partial(lambda sealed, _: (sealed, None), bytes(altered)))
        with fails(E.UNAUTHENTICATED):
            store.decide(STATUS)
    file.update(lambda _: (row.sealed_state, None))
    assert denial(store) is None
    # The same bytes under another state identifier do not authenticate.
    path.unlink()
    file.create(replace(row, state_id=v1.agent_state_id(b"\x09" * 16)))
    with fails(E.UNAUTHENTICATED):
        server(path)


def test_missing_and_replaced_files_are_denied(path: Path) -> None:
    allowing(admin_store(path))
    store = server(path)
    call = begin(store)
    path.unlink()
    for operation in (lambda: store.decide(STATUS), lambda: store.revalidate(call)):
        with pytest.raises(AgentStoreError, match=r"^agent state file not found$") as caught:
            operation()
        assert caught.value == AgentStoreError(E.STORAGE, MISSING)
    assert not path.exists(), "state is never created implicitly"
    allowing(admin_store(path))
    with fails(E.REPLACED):
        store.decide(STATUS)
    with fails(E.REPLACED):
        store.finish_call(call)
    with fails(E.STORAGE, StorageError(StorageErrorKind.ALREADY_EXISTS)):
        admin_store(path)


def test_unusable_limits_are_refused_at_creation(path: Path) -> None:
    with fails(E.INVALID_LIMITS):
        admin_store(path, Limits(max_concurrent_calls=0))
    assert not path.exists()


def test_the_file_shows_no_plaintext(path: Path) -> None:
    asking(admin_store(path))
    ask(server(path))
    data = path.read_bytes()
    for needle in (DESCRIPTION, "Synthetic agent", "entries.trash", "rec1"):
        assert needle.encode() not in data


def test_vault_key_rotation_denies_until_the_state_is_resealed(path: Path) -> None:
    passphrase = b"synthetic agent store passphrase"
    staged = UnlockedVault.create(passphrase, KdfProfile.V1_MINIMUM)
    vault_id = staged.snapshot.header.vault_id
    old = staged.session.agent_state_key
    admin = AdminStore.create(path, vault_id, old(), Limits(), Hand())
    store = AgentStore(path, vault_id, old(), AGENT, Hand())
    new = staged.session.rotate(staged.snapshot, passphrase).session.agent_state_key
    with fails(E.UNAUTHENTICATED):
        AgentStore(path, vault_id, new(), AGENT)
    # A disable request made before resealing is not lost.
    request_disable(path)
    admin.reseal(new())
    AgentStore(path, vault_id, new(), AGENT)
    with fails(E.UNAUTHENTICATED):
        AgentStore(path, vault_id, old(), AGENT)
    with fails(E.UNAUTHENTICATED):
        store.decide(STATUS)
    assert look(admin, lambda p: p.kill_switch)


def test_rollback_to_an_older_copy_is_not_detected(path: Path) -> None:
    """A documented limitation, not a feature."""
    allowing(admin_store(path), max_uses=1)
    old = path.read_bytes()
    store = server(path)
    assert [denial(store), denial(store)] == [None, R.USES_EXHAUSTED]
    path.write_bytes(old)
    assert denial(store) is None


def test_a_full_state_keeps_working_and_can_be_emptied(path: Path) -> None:
    hand = Hand()
    admin = admin_store(path, clock=hand)
    allowing(admin)
    entries = frozenset(EntryRef(f"{i:0>128}") for i in range(256))
    filler = Constraints(expires=T0 + 1_000, entries=entries)
    added = 0
    with fails(E.TOO_LARGE):
        while added < 1_000:
            grant(admin, Capability.ENTRIES_LIST, filler)
            added += 1
    assert added > 10
    # Agents still have room, and the user can still act.
    assert denial(server(path, hand)) is None
    hand.offset = 1_000
    assert admin.update(lambda policy, now: policy.remove_ended_grants(now)) == added
    grant(admin, Capability.ENTRIES_LIST, hour())


def test_state_written_by_the_rust_version_opens(path: Path) -> None:
    manifest = rust_manifest()
    path.write_bytes((RUST / "rust-agent-state.sqlite").read_bytes())
    vault_id = v1.vault_id(bytes.fromhex(manifest["vault_id"]))
    sealing_key = bytes.fromhex(manifest["agent_state_key"])
    admin = AdminStore(path, vault_id, SecretKey(sealing_key), Hand(1_000))

    def read(policy: Policy) -> None:
        (identity,) = policy.identities
        assert identity.id == AGENT
        assert identity.display_name.value == "Synthetic agent"
        assert identity.expires == T0 + 7_200_000
        status, trash, use = policy.grants
        assert (status.capability, status.uses) == (STATUS_CAPABILITY, 1)
        assert status.constraints.max_uses == 5
        assert trash.capability is Capability.ENTRIES_TRASH
        assert trash.constraints.requires_approval
        names = {entry.value for entry in trash.constraints.entries or ()}
        assert names == {"rec1", "a-longer-reference"}
        assert use.capability is Capability.CREDENTIAL_USE
        assert use.constraints.tags
        assert use.constraints.categories
        assert use.constraints.destinations
        assert use.constraints.parameters
        (approval,) = policy.approvals
        assert (approval.id.seq, approval.state) == (1, ApprovalState.PENDING)
        assert policy.in_flight(AGENT) == 1
        assert policy.clock == T0 + 1_000

    look(admin, read)
    store = AgentStore(path, vault_id, SecretKey(sealing_key), AGENT, Hand(1_001))
    assert denial(store) is None


# ----- Several processes -----------------------------------------------------

PROCESSES = 6
ROOMY = Limits(max_concurrent_calls=100, max_calls_per_window=1_000)


class Process:
    def __init__(self, role: str, state: Path) -> None:
        self._child = subprocess.Popen(
            [sys.executable, "-m", "tests.integration.agents", role, str(state)],
            cwd=Path(__file__).parents[2],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )

    def hear(self) -> str:
        assert self._child.stdout
        line = self._child.stdout.readline()
        assert line, "child ended"
        return line.rstrip()

    def go(self) -> None:
        assert self._child.stdin
        self._child.stdin.write("\n")
        self._child.stdin.flush()

    def finish(self) -> tuple[int, list[str]]:
        output, _ = self._child.communicate(timeout=120)
        return self._child.returncode, output.splitlines()


def start_all(role: str, state: Path) -> list[Process]:
    """Start every process, and release them only once all are ready."""
    processes = [Process(role, state) for _ in range(PROCESSES)]
    for process in processes:
        assert process.hear() == "ready"
    for process in processes:
        process.go()
    return processes


def race(role: str, state: Path) -> Counter[str]:
    reports: Counter[str] = Counter()
    for process in start_all(role, state):
        code, lines = process.finish()
        assert code == 0
        reports.update(lines)
    return reports


def test_a_use_limit_holds_across_processes(path: Path) -> None:
    admin = admin_store(path, ROOMY)
    allowing(admin, max_uses=17)
    reports = race("use", path)
    unfinished = reports.pop("unfinished", 0)
    assert reports == {"allow": 17, "uses_exhausted": PROCESSES * 6 - 17}
    assert look(admin, lambda p: (p.grants[0].uses, p.in_flight(AGENT))) == (17, unfinished)


def test_a_rate_limit_holds_across_processes(path: Path) -> None:
    allowing(admin_store(path, replace(ROOMY, max_calls_per_window=11)))
    reports = race("use", path)
    reports.pop("unfinished", 0)
    assert reports == {"allow": 11, "rate_limit": PROCESSES * 6 - 11}


def test_a_concurrency_limit_holds_across_processes(path: Path) -> None:
    allowing(admin_store(path, replace(ROOMY, max_concurrent_calls=5)))
    assert race("hold", path) == {"allow": 5, "concurrency_limit": PROCESSES * 2 - 5}


def test_an_approval_is_used_once_across_processes(path: Path) -> None:
    admin = admin_store(path, ROOMY)
    asking(admin)
    shown = ask(server(path, Hand()))
    admin.update(lambda policy, now: policy.approve(shown, DIGEST, now))
    reports = race("approved", path)
    reports.pop("unfinished", 0)
    assert reports == {"allow": 1, "approval_required": PROCESSES - 1}


def _switch(admin: AdminStore, *states: bool) -> None:
    for engaged in states:
        admin.update(partial(lambda on, policy, _: policy.set_kill_switch(on), engaged))


INTERRUPTIONS: dict[ReasonCode, list[Callable[[AdminStore, Path], None]]] = {
    R.KILL_SWITCH_ENGAGED: [
        lambda admin, _: _switch(admin, True),
        lambda _, path: request_disable(path),
    ],
    R.CALL_INTERRUPTED: [lambda admin, _: _switch(admin, True, False)],
    R.IDENTITY_REVOKED: [
        lambda admin, _: admin.update(lambda policy, _: policy.revoke_identity(AGENT))
    ],
}


@pytest.mark.parametrize(
    ("reason", "change"),
    [(reason, change) for reason, changes in INTERRUPTIONS.items() for change in changes],
)
def test_changes_in_one_process_stop_calls_in_another(
    path: Path, reason: ReasonCode, change: Callable[[AdminStore, Path], None]
) -> None:
    admin = admin_store(path, ROOMY)
    allowing(admin)
    process = Process("live-call", path)
    assert process.hear() == "ready"
    process.go()
    assert process.hear() == "started"
    change(admin, path)
    process.go()
    assert process.finish() == (0, [reason.value])


def test_agents_that_flood_the_lock_can_still_be_disabled(path: Path) -> None:
    admin_store(path, replace(ROOMY, max_calls_per_window=5))
    processes = start_all("flood", path)
    for process in processes:
        assert process.hear() == "flooding"
    request_disable(path)
    for process in processes:
        assert process.finish() == (0, ["stopped"])


def test_a_process_that_dies_during_a_call_frees_its_slot_when_the_lease_ends(path: Path) -> None:
    hand = Hand()
    admin = admin_store(path, replace(ROOMY, max_concurrent_calls=1), hand)
    allowing(admin)
    process = Process("die-after-allow", path)
    assert process.hear() == "ready"
    process.go()
    assert process.finish() == (3, [])
    survivor = server(path, hand)
    # The child decided at 1 ms and the call timeout is ten seconds.
    hand.offset = 10_000
    assert denial(survivor) is R.CONCURRENCY_LIMIT
    hand.offset = 10_001
    assert denial(survivor) is None
    assert look(admin, lambda p: p.grants[0].uses) == 2, "its use stays spent"


def test_a_process_that_dies_in_a_transaction_changes_nothing(path: Path) -> None:
    admin = admin_store(path, ROOMY)
    allowing(admin)
    before = path.read_bytes()
    assert Process("die-in-transaction", path).finish() == (3, ["in transaction"])
    assert path.read_bytes() == before
    assert look(admin, lambda p: p.grants[0].uses) == 0
