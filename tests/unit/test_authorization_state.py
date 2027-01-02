"""State export, validating restore, and the stored encoding."""

from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest

from lorexisvault.authorization import codec
from lorexisvault.authorization.model import (
    TIME_MAX,
    Approval,
    ApprovalState,
    Call,
    Capability,
    EntryFacts,
    EntryField,
    Grant,
    Identity,
    Limits,
    ReasonCode,
    Request,
)
from lorexisvault.authorization.policy import Policy, PolicyState, RestoreErrorKind
from lorexisvault.authorization.text import (
    ApprovalId,
    DisplayName,
    GrantId,
    OperationDescription,
    agent_id,
    instance_id,
    operation_digest,
)
from lorexisvault.vault_format import FormatError, FormatErrorKind, cbor
from tests.helpers import fails

from .agents import (
    HOUR,
    STATUS,
    agent,
    allowed,
    at,
    categories,
    check,
    context,
    dests,
    digest,
    existing,
    grant,
    hour,
    instance,
    params,
    pending,
    policy,
    refs,
    start,
    tags,
)

VAULT, TRASH = Capability.VAULT_STATUS, Capability.ENTRIES_TRASH
E = RestoreErrorKind


def trash(byte: int) -> Request:
    return Request(TRASH, existing("rec1"), approval=context(byte))


def populated() -> tuple[Policy, ApprovalId]:
    """A used grant, a revoked grant, an approved approval, and a rate log."""
    p = policy()
    grant(p, 1, VAULT, hour(max_uses=2))
    p.revoke_grant(grant(p, 2, VAULT, hour()))
    grant(p, 1, TRASH, hour(requires_approval=True))
    assert check(p, 1, STATUS, at(5)) == 1
    approval = pending(p, 1, trash(1), at(6))
    p.approve(approval, operation_digest(digest(1)), at(7))
    p.revoke_identity(agent(2))
    return p, approval


def restore(state: PolicyState, n: int = 9, limits: Limits | None = None) -> Policy:
    return Policy.restore(limits or Limits(), instance_id(instance(n)), state)


def test_a_round_trip_keeps_everything() -> None:
    p, approval = populated()
    call = start(p, 1, STATUS, at(8))
    state = p.export_state()
    assert (state.clock, len(state.grants), len(state.approvals)) == (at(8), 3, 1)
    q = restore(state)
    assert q.export_state() == state
    assert q.in_flight(agent(1)) == 1, "calls in progress are stored"
    # Uses are never reset, and the revoked identity stays revoked.
    assert check(q, 1, STATUS, at(9)) is ReasonCode.USES_EXHAUSTED
    assert check(q, 2, STATUS, at(9)) is ReasonCode.IDENTITY_REVOKED
    # The restored approval keeps its identifier and is usable once.
    assert [(a.id, a.state) for a in q.approvals] == [(approval, ApprovalState.APPROVED)]
    assert allowed(q, 1, trash(1), at(9))
    following = pending(q, 1, trash(2), at(9))
    assert following.instance == instance(9)
    assert following.seq > approval.seq
    with fails(ReasonCode.CALL_UNKNOWN):
        q.gate(agent(1)).revalidate(call, at(9))


def test_restore_keeps_the_kill_switch_and_clock() -> None:
    p, _ = populated()
    p.set_kill_switch(True)
    q = restore(p.export_state())
    assert q.approvals == []
    assert check(q, 1, STATUS, at(1)) is ReasonCode.KILL_SWITCH_ENGAGED
    assert q.clock == at(7)


def test_restore_keeps_future_grants_inactive_after_a_clock_reset() -> None:
    p = policy()
    p.add_grant(agent(1), VAULT, hour(), at(100))
    p.reset_clock(at(5))
    q = restore(p.export_state())
    assert q.export_state() == p.export_state()
    assert check(q, 1, STATUS, at(99)) is ReasonCode.GRANT_NOT_YET_VALID
    assert check(q, 1, STATUS, at(100)) == 1


def test_interruption_does_not_depend_on_the_epoch_counter() -> None:
    p = policy()
    grant(p, 1, VAULT, hour())
    q = restore(replace(p.export_state(), epoch=TIME_MAX))
    gate = q.gate(agent(1))

    def toggle() -> None:
        q.set_kill_switch(True)
        q.set_kill_switch(False)

    interruptions: tuple[Callable[[], None], ...] = (toggle, lambda: q.reset_clock(at(2)))
    for interrupt in interruptions:
        call = start(q, 1, STATUS, at(1))
        interrupt()
        with fails(ReasonCode.CALL_INTERRUPTED):
            gate.revalidate(call, at(2))
        assert q.in_flight(agent(1)) == 1
        gate.finish_call(call)
    assert q.export_state().epoch == TIME_MAX


def test_export_drops_expired_approvals() -> None:
    p, _ = populated()
    p.prune(at(HOUR))
    assert p.export_state().approvals == ()


def stored_call(seq: int, n: int, grant_id: int) -> Call:
    return Call(seq, instance_id(instance(1)), agent(n), GrantId(grant_id), at(1_000))


def test_restore_rejects_inconsistent_state() -> None:
    p, _ = populated()
    good = p.export_state()
    restore(good)
    with fails(E.INVALID_LIMITS):
        restore(good, limits=Limits(max_concurrent_calls=0))
    first, approval = good.grants[0], good.approvals[0]
    log = good.rate_logs[0]

    def grants(**changes: Any) -> PolicyState:
        return replace(good, grants=(replace(first, **changes), *good.grants[1:]))

    def approvals(**changes: Any) -> PolicyState:
        return replace(good, approvals=(replace(approval, **changes),))

    later = ApprovalId(instance_id(instance(1)), good.next_approval)
    cases: list[tuple[PolicyState, RestoreErrorKind]] = [
        *((replace(good, **{n: 0}), E.INVALID_COUNTER) for n in ("next_grant", "next_call")),  # type: ignore[arg-type]
        (replace(good, identities=good.identities * 2), E.DUPLICATE_IDENTITY),
        (replace(good, grants=(*good.grants, first)), E.DUPLICATE_GRANT),
        (grants(id=GrantId(good.next_grant)), E.GRANT_ID_OUT_OF_RANGE),
        (grants(id=GrantId(0)), E.GRANT_ID_OUT_OF_RANGE),
        (grants(agent=agent(7)), E.UNKNOWN_IDENTITY),
        (grants(uses=3), E.USES_ABOVE_MAX),
        (grants(constraints=hour(max_uses=0)), E.INVALID_CONSTRAINTS),
        (grants(constraints=hour(expires=first.created)), E.INVALID_CONSTRAINTS),
        (grants(capability=Capability.CREDENTIAL_USE), E.INVALID_CONSTRAINTS),
        (replace(good, approvals=good.approvals * 2), E.DUPLICATE_APPROVAL),
        (approvals(id=later), E.APPROVAL_ID_OUT_OF_RANGE),
        (approvals(grant=GrantId(1)), E.INVALID_APPROVAL),
        (approvals(grant=GrantId(2)), E.UNKNOWN_GRANT),
        (approvals(requested=TIME_MAX, expires=TIME_MAX), E.INVALID_APPROVAL),
        (approvals(requested=at(8)), E.TIME_AFTER_CLOCK),
        (approvals(operation=trash(1)), E.INVALID_APPROVAL),
        (replace(good, rate_logs=(log, log)), E.INVALID_RATE_LOG),
        (
            replace(good, rate_logs=((log[0], (*log[1], at(1_000_000))),)),
            E.TIME_AFTER_CLOCK,
        ),
        *(
            (replace(good, calls=calls), kind)
            for calls, kind in (
                ((stored_call(0, 1, 1),), E.CALL_ID_OUT_OF_RANGE),
                ((stored_call(good.next_call, 1, 1),), E.CALL_ID_OUT_OF_RANGE),
                ((stored_call(1, 7, 1),), E.UNKNOWN_IDENTITY),
                ((stored_call(1, 1, 2),), E.UNKNOWN_GRANT),  # Agent 2's grant.
                ((stored_call(1, 1, 1),) * 2, E.DUPLICATE_CALL),
            )
        ),
    ]
    for state, kind in cases:
        with fails(kind):
            restore(state)


def test_a_tighter_rate_limit_keeps_the_newest_log_entries() -> None:
    p = policy()
    grant(p, 1, VAULT, hour())
    assert all(allowed(p, 1, STATUS, at(t)) for t in range(10))
    q = restore(p.export_state(), limits=Limits(max_calls_per_window=3))
    assert q.export_state().rate_logs == ((agent(1), (at(7), at(8), at(9))),)
    assert check(q, 1, STATUS, at(10)) is ReasonCode.RATE_LIMIT


def test_calls_are_shared_between_instances() -> None:
    a = policy()
    grant(a, 1, VAULT, hour())
    a1, a2 = (start(a, 1, STATUS, at(1)) for _ in range(2))
    b = restore(a.export_state(), 2)
    b1, b2 = (start(b, 1, STATUS, at(2)) for _ in range(2))
    # Four calls over two processes reach the limit of four.
    assert check(b, 1, STATUS, at(2)) is ReasonCode.CONCURRENCY_LIMIT
    # Neither process can continue or finish the other's call.
    assert a1.seq != b1.seq
    with fails(ReasonCode.CALL_UNKNOWN):
        b.gate(agent(1)).revalidate(a1, at(2))
    b.gate(agent(1)).finish_call(a1)
    assert b.in_flight(agent(1)) == 4
    # The first process finds its own call again after a reload.
    a = restore(b.export_state(), 1)
    a.gate(agent(1)).revalidate(a2, at(3))
    a.set_kill_switch(True)
    a.set_kill_switch(False)
    b = restore(a.export_state(), 2)
    with fails(ReasonCode.CALL_INTERRUPTED):
        b.gate(agent(1)).revalidate(b1, at(3))
    for call in (b1, b2):
        b.gate(agent(1)).finish_call(call)
    assert b.in_flight(agent(1)) == 2


def test_a_shorter_call_timeout_shortens_stored_leases() -> None:
    p = policy()
    grant(p, 1, VAULT, hour())
    start(p, 1, STATUS, at(1))
    q = restore(p.export_state(), limits=Limits(call_timeout=100))
    for now, count in ((100, 1), (101, 0)):
        q.prune(at(now))
        assert q.in_flight(agent(1)) == count


# ----- Encoding --------------------------------------------------------------


def full_state() -> PolicyState:
    """Synthetic state that uses every field of every record."""
    who, run = agent_id(bytes([7]) * 16), instance_id(bytes([9]) * 16)
    (destination,) = dests("https://api.example.test:8443")
    facts = existing("rec1", "work", "api", category="Login")
    constraints = hour(
        expires=90_000,
        entries=refs("rec2", "rec1"),
        tags=tags("work"),
        categories=categories("Login"),
        destinations=[destination],
        parameters=params("method"),
        max_uses=300,
        requires_approval=True,
    )
    operation = Request(
        Capability.CREDENTIAL_USE,
        facts,
        facts,
        result_filter=True,
        destination=destination,
        parameters=params("method"),
        fields=frozenset({EntryField.HOST}),
        searched=frozenset({EntryField.TAGS}),
    )
    everything = hour(expires=80_000, parameters=[], fields=frozenset(EntryField))
    return PolicyState(
        kill_switch=True,
        epoch=TIME_MAX,
        clock=50_000,
        next_grant=5,
        next_approval=6,
        next_call=7,
        identities=(Identity(who, DisplayName("Synthetic agent"), 1, 99_000, True),),
        grants=(
            Grant(GrantId(1), who, Capability.CREDENTIAL_USE, constraints, 2, 299, True),
            Grant(GrantId(2), who, Capability.ENTRIES_LIST, everything, 3),
        ),
        approvals=tuple(
            Approval(
                ApprovalId(run, seq),
                who,
                GrantId(1),
                operation_digest(digest(3)),
                operation if seq > 1 else replace(operation, entry=EntryFacts(None)),
                OperationDescription("Use rec1"),
                40_000,
                70_000,
                state,
            )
            for seq, state in enumerate(ApprovalState, 1)
        ),
        calls=(Call(6, run, who, GrantId(2), 55_000, True),),
        rate_logs=((who, (49_000, 50_000)),),
    )


GOOD = codec.encode(Limits(), full_state())


class Tree:
    """An independent reader and writer of the CBOR used here."""

    def __init__(self, data: bytes) -> None:
        self._data, self._at = data, 0
        self.root = self._read()

    def _read(self) -> Any:
        first = self._data[self._at]
        if first >= 0xF4:
            self._at += 1
            return {0xF4: False, 0xF5: True, 0xF6: None}[first]
        head = cbor.read_head(self._data, self._at)
        self._at += head.length
        if head.major == cbor.MAJOR_UNSIGNED:
            return head.value
        if head.major == cbor.MAJOR_ARRAY:
            return [self._read() for _ in range(head.value)]
        raw = self._data[self._at : self._at + head.value]
        self._at += head.value
        return raw if head.major == cbor.MAJOR_BYTES else raw.decode()

    def find(self, path: list[int]) -> Any:
        value = self.root
        for index in path:
            value = value[index]
        return value

    def encoded(self) -> bytes:
        return _write(self.root)


def _write(value: Any) -> bytes:
    match value:
        case None:
            return b"\xf6"
        case bool():
            return b"\xf5" if value else b"\xf4"
        case int():
            return cbor.unsigned(value)
        case str():
            return cbor.text(value)
        case bytes():
            return cbor.byte_string(value)
        case _:
            return cbor.array(*map(_write, value))


def malformed(data: bytes) -> None:
    with fails(FormatErrorKind.MALFORMED):
        codec.decode(data)


def test_every_field_round_trips() -> None:
    limits = Limits(max_result_items=3, call_timeout=1_234)
    assert codec.decode(codec.encode(limits, full_state())) == (limits, full_state())
    assert Tree(GOOD).encoded() == GOOD


@pytest.mark.parametrize(
    ("path", "replacement"),
    [
        ([2, 7, 0, 2], "entries.everything"),
        ([2, 7, 0, 2], "Entries.List"),
        ([2, 7, 1, 3, 6, 0], "password"),
        ([2, 7, 0, 3, 4, 0], "https://*.example.test:443"),
        ([2, 7, 0, 3, 4, 0], "https://api.example.test"),
        ([2, 8, 0, 9], 3),
        ([2, 0], 1),
        ([2, 6, 0, 0], bytes(16)),
        ([2, 6, 0, 3], 1),
        ([1, 0], 1 << 32),
        ([2, 7, 0, 5], 1 << 32),
        ([2, 8, 0, 4], bytes(31)),
    ],
)
def test_unknown_names_and_values_are_errors(path: list[int], replacement: object) -> None:
    tree = Tree(GOOD)
    tree.find(path[:-1])[path[-1]] = replacement
    malformed(tree.encoded())


def test_every_array_length_is_exact() -> None:
    def paths(value: Any, path: list[int]) -> list[list[int]]:
        if not isinstance(value, list):
            return []
        inner = [paths(item, [*path, index]) for index, item in enumerate(value)]
        return [path, *(each for group in inner for each in group)]

    found = paths(Tree(GOOD).root, [])
    assert len(found) > 40
    for path in found:
        # Null is not a member of any list or a value of any extra field.
        tree = Tree(GOOD)
        tree.find(path).append(None)
        malformed(tree.encoded())


def test_versions_and_non_canonical_bytes_are_rejected() -> None:
    tree = Tree(GOOD)
    tree.root[0] = 2
    with fails(FormatErrorKind.UNSUPPORTED_VERSION):
        codec.decode(tree.encoded())
    malformed(GOOD + b"\0")
    # The version written as a two-byte integer.
    assert GOOD[:2] == b"\x83\x01"
    malformed(b"\x83\x18\x01" + GOOD[2:])
    # A set with a duplicate member, and one out of order.
    selector = [2, 7, 0, 3, 1]
    tree = Tree(GOOD)
    tree.find(selector).append("rec2")
    malformed(tree.encoded())
    tree = Tree(GOOD)
    tree.find(selector).reverse()
    malformed(tree.encoded())


@pytest.mark.parametrize("records", [7, 8])
def test_records_must_be_in_strict_order(records: int) -> None:
    tree = Tree(GOOD)
    tree.find([2, records])[:2] = reversed(tree.find([2, records])[:2])
    malformed(tree.encoded())
    tree = Tree(GOOD)
    tree.find([2, records]).insert(0, tree.find([2, records, 0]))
    malformed(tree.encoded())


def test_truncated_and_altered_bytes_never_decode_differently() -> None:
    for length in range(len(GOOD)):
        malformed(GOOD[:length])
    for index in range(len(GOOD)):
        for bit in range(8):
            data = bytearray(GOOD)
            data[index] ^= 1 << bit
            try:
                decoded = codec.decode(bytes(data))
            except FormatError:
                continue
            assert codec.encode(*decoded) == data
