"""The administrator surface and approvals."""

from dataclasses import replace

import pytest

from lorexisvault.authorization.model import (
    MAX_REQUEST_SET_MEMBERS,
    MAX_SELECTOR_MEMBERS,
    TIME_MAX,
    ApprovalRequired,
    ApprovalState,
    Capability,
    Constraints,
    EntryField,
    Limits,
    ReasonCode,
    Request,
)
from lorexisvault.authorization.policy import AdminErrorKind, Policy
from lorexisvault.authorization.text import ApprovalId, GrantId, operation_digest
from tests.helpers import fails

from .agents import (
    HOUR,
    STATUS,
    T0,
    agent,
    allowed,
    at,
    check,
    context,
    dests,
    digest,
    empty,
    existing,
    grant,
    hour,
    identity,
    instance,
    params,
    pending,
    policy,
    start,
    tags,
)

A = AdminErrorKind
STATUS_CAPABILITY = Capability.VAULT_STATUS
TRASH = Capability.ENTRIES_TRASH


def test_grants_need_a_future_expiry_within_the_maximum_lifetime() -> None:
    p, day = policy(), 24 * HOUR
    for expires, kind in (
        (at(0), A.EXPIRY_NOT_IN_FUTURE),
        (T0 - 1, A.EXPIRY_NOT_IN_FUTURE),
        (at(day + 1), A.LIFETIME_TOO_LONG),
        (TIME_MAX, A.LIFETIME_TOO_LONG),
    ):
        with fails(kind):
            grant(p, 1, STATUS_CAPABILITY, hour(expires=expires))
    assert grant(p, 1, STATUS_CAPABILITY, hour(expires=at(day))) == 1
    short = policy(Limits(max_grant_lifetime=60_000))
    with fails(A.LIFETIME_TOO_LONG):
        grant(short, 1, STATUS_CAPABILITY, hour())
    assert grant(short, 1, STATUS_CAPABILITY, hour(expires=at(60_000))) == 1


@pytest.mark.parametrize(
    ("capability", "constraints", "kind"),
    [
        (STATUS_CAPABILITY, hour(max_uses=0), A.ZERO_MAX_USES),
        (Capability.ENTRIES_LIST, hour(entries=[]), A.EMPTY_SELECTOR),
        (Capability.ENTRIES_LIST, hour(tags=[]), A.EMPTY_SELECTOR),
        (Capability.ENTRIES_LIST, hour(categories=[]), A.EMPTY_SELECTOR),
        (Capability.CREDENTIAL_USE, hour(destinations=[]), A.EMPTY_SELECTOR),
        (Capability.CREDENTIAL_USE, hour(), A.DESTINATIONS_REQUIRED),
        (
            Capability.ENTRIES_LIST,
            hour(destinations=dests("https://api.example.com")),
            A.CONSTRAINT_NOT_APPLICABLE,
        ),
        (STATUS_CAPABILITY, hour(tags=tags("work")), A.CONSTRAINT_NOT_APPLICABLE),
        *(
            (capability, hour(fields=frozenset({EntryField.HOST})), A.CONSTRAINT_NOT_APPLICABLE)
            for capability in (
                Capability.ENTRIES_CREATE,
                Capability.ENTRIES_UPDATE,
                Capability.ENTRIES_TRASH,
                Capability.GENERATE_PASSWORD,
                STATUS_CAPABILITY,
            )
        ),
    ],
)
def test_malformed_constraints_are_rejected_not_ignored(
    capability: Capability, constraints: Constraints, kind: AdminErrorKind
) -> None:
    p = policy()
    with fails(kind):
        grant(p, 1, capability, constraints)
    assert p.grants == []
    destinations = dests("https://api.example.com")
    grant(p, 1, Capability.CREDENTIAL_USE, hour(destinations=destinations))


def test_grants_need_a_current_identity() -> None:
    p = empty()
    with fails(A.UNKNOWN_IDENTITY):
        grant(p, 1, STATUS_CAPABILITY, hour())
    p.add_identity(identity(1, at(10)))
    with fails(A.IDENTITY_NOT_CURRENT):
        p.add_grant(agent(1), STATUS_CAPABILITY, hour(), at(10))
    p.revoke_identity(agent(1))
    with fails(A.IDENTITY_REVOKED):
        grant(p, 1, STATUS_CAPABILITY, hour())


def test_identifiers_of_identities_are_not_reused() -> None:
    p = empty()
    p.add_identity(identity(1))
    with fails(A.IDENTITY_EXISTS):
        p.add_identity(identity(1))
    with fails(A.UNKNOWN_IDENTITY):
        p.revoke_identity(agent(3))
    assert len(p.identities) == 1


def test_grant_identifiers_increase_and_unknown_grants_cannot_be_revoked() -> None:
    p = policy()
    assert [grant(p, 1, STATUS_CAPABILITY, hour()) for _ in range(2)] == [1, 2]
    p.revoke_grant(GrantId(1))
    assert [g.revoked for g in p.grants] == [True, False]
    with fails(A.UNKNOWN_GRANT):
        p.revoke_grant(GrantId(5))


def test_update_grants_that_retag_must_require_approval() -> None:
    p = policy()
    for name in ("tags", "category"):
        with fails(A.RETAG_REQUIRES_APPROVAL):
            grant(p, 1, Capability.ENTRIES_UPDATE, hour(parameters=params("title", name)))
        grant(
            p,
            1,
            Capability.ENTRIES_UPDATE,
            hour(parameters=params(name), requires_approval=True),
        )
    # Other capabilities may name the parameters freely.
    grant(p, 1, Capability.ENTRIES_CREATE, hour(parameters=params("tags")))


def test_administrator_calls_advance_the_clock() -> None:
    p = policy()
    p.add_grant(agent(1), STATUS_CAPABILITY, hour(), at(500))
    assert p.clock == at(500)
    with fails(A.EXPIRY_NOT_IN_FUTURE):
        grant(p, 1, STATUS_CAPABILITY, hour(expires=at(400)))


def test_ended_grants_are_removed_unless_in_use() -> None:
    p = policy()
    live = grant(p, 1, STATUS_CAPABILITY, hour())
    expired = grant(p, 1, Capability.ENTRIES_LIST, hour(expires=at(50)))
    revoked = grant(p, 2, Capability.ENTRIES_LIST, hour())
    p.revoke_grant(revoked)
    in_use = grant(p, 2, STATUS_CAPABILITY, hour())
    call = start(p, 2, STATUS, at(1))
    p.revoke_grant(in_use)
    assert p.remove_ended_grants(at(49)) == 1
    assert [g.id for g in p.grants] == [live, expired, in_use]
    assert p.remove_ended_grants(at(50)) == 1
    assert [g.id for g in p.grants] == [live, in_use]
    with fails(ReasonCode.GRANT_REVOKED):
        p.gate(agent(2)).revalidate(call, at(51))
    p.gate(agent(2)).finish_call(call)
    assert p.remove_ended_grants(at(51)) == 1
    # Identifiers are not reused.
    assert grant(p, 1, STATUS_CAPABILITY, hour()) > in_use


def test_set_sizes_are_bounded() -> None:
    p = policy()

    def many(count: int) -> list[str]:
        return [f"t{i}" for i in range(count)]

    inspect = Capability.ENTRIES_INSPECT
    grant(p, 1, inspect, hour(tags=tags(*many(MAX_SELECTOR_MEMBERS))))
    with fails(A.SELECTOR_TOO_LARGE):
        grant(p, 1, inspect, hour(tags=tags(*many(MAX_SELECTOR_MEMBERS + 1))))
    most = Request(inspect, existing("rec1", *many(MAX_REQUEST_SET_MEMBERS)))
    assert allowed(p, 1, most, at(0))
    over = Request(inspect, existing("rec1", *many(MAX_REQUEST_SET_MEMBERS + 1)))
    assert check(p, 1, over, at(0)) is ReasonCode.INVALID_REQUEST


# ----- Approvals -------------------------------------------------------------


def trash(byte: int, entry: str = "rec1") -> Request:
    return Request(TRASH, existing(entry), approval=context(byte))


def approving(limits: Limits | None = None, *agents: int, **constraints: object) -> Policy:
    p = policy(limits)
    for n in agents or (1,):
        grant(p, n, TRASH, hour(requires_approval=True, **constraints))  # type: ignore[arg-type]
    return p


def approve(p: Policy, approval: ApprovalId, byte: int, now: int) -> None:
    p.approve(approval, operation_digest(digest(byte)), now)


def deny(p: Policy, approval: ApprovalId, byte: int, now: int) -> None:
    p.deny_approval(approval, operation_digest(digest(byte)), now)


def state(p: Policy, approval: ApprovalId) -> ApprovalState | None:
    record = p.approval(approval)
    return record.state if record else None


def uses(p: Policy, grant_id: int = 1) -> int:
    record = p.grant(GrantId(grant_id))
    assert record
    return record.uses


def test_approval_is_required_bound_to_the_digest_and_used_once() -> None:
    p = approving()
    without = Request(TRASH, existing("rec1"))
    assert check(p, 1, without, at(1)) is ReasonCode.OPERATION_DIGEST_REQUIRED
    first = p.gate(agent(1)).decide(trash(1), at(1))
    assert isinstance(first, ApprovalRequired)
    assert first.digest == digest(1)
    shown = first.approval
    # Asking again reuses the pending record and takes no use.
    assert pending(p, 1, trash(1), at(2)) == shown
    assert uses(p) == 0
    (record,) = p.approvals
    assert (record.state, record.digest, record.grant) == (ApprovalState.PENDING, digest(1), 1)
    assert record.operation == without
    assert record.description.value == "Synthetic operation 1"
    assert "Synthetic operation" not in repr(record)
    approve(p, shown, 1, at(3))
    with fails(A.APPROVAL_NOT_PENDING):
        approve(p, shown, 1, at(3))
    assert check(p, 1, trash(1), at(4)) == 1
    assert uses(p) == 1
    assert p.approvals == []
    assert pending(p, 1, trash(1), at(5)) != shown


def test_approving_needs_the_digest_shown_with_the_identifier() -> None:
    p = approving()
    shown = pending(p, 1, trash(1), at(1))
    for answer in (approve, deny):
        with fails(A.DIGEST_MISMATCH):
            answer(p, shown, 2, at(2))
    assert state(p, shown) is ApprovalState.PENDING
    approve(p, shown, 1, at(2))


def test_approval_identifiers_from_another_instance_never_match() -> None:
    first, second = policy(n=1), policy(n=2)
    for p in (first, second):
        grant(p, 1, TRASH, hour(requires_approval=True))
    shown = pending(first, 1, trash(1), at(1))
    new = pending(second, 1, trash(2, "bank"), at(2))
    assert (shown.seq, new.instance) == (new.seq, instance(2))
    assert shown != new
    with fails(A.UNKNOWN_APPROVAL):
        approve(second, shown, 1, at(3))


def test_an_approval_for_another_digest_is_not_honored() -> None:
    p = approving()
    shown = pending(p, 1, trash(1), at(1))
    approve(p, shown, 1, at(2))
    assert pending(p, 1, trash(2), at(3)) != shown
    assert allowed(p, 1, trash(1), at(4))


def test_an_approval_is_bound_to_the_whole_operation() -> None:
    p = policy()
    (to_a,), (to_b,) = dests("https://a.example"), dests("https://b.example")
    use = Capability.CREDENTIAL_USE
    grant(p, 1, use, hour(destinations=[to_a, to_b], requires_approval=True))
    request = Request(use, existing("rec1"), destination=to_a, approval=context(1))
    shown = pending(p, 1, request, at(1))
    approve(p, shown, 1, at(2))
    for swapped in (
        replace(request, entry=existing("rec2")),
        replace(request, destination=to_b),
        replace(request, parameters=params("body")),
        replace(request, approval=context(1, "Something harmless")),
    ):
        assert check(p, 1, swapped, at(3)) is ReasonCode.APPROVAL_MISMATCH
    assert state(p, shown) is ApprovalState.APPROVED
    assert allowed(p, 1, request, at(4))


def test_an_approval_under_one_grant_does_not_serve_another() -> None:
    p = policy()
    grant(p, 1, TRASH, hour(expires=at(1_000), requires_approval=True))
    long = grant(p, 1, TRASH, hour(requires_approval=True))
    shown = pending(p, 1, trash(1), at(1))
    assert [a.grant for a in p.approvals] == [1]
    approve(p, shown, 1, at(2))
    # After the first grant expires, its approval does not carry over.
    fresh = pending(p, 1, trash(1), at(1_000))
    assert fresh != shown
    assert p.approvals[-1].grant == long


def test_an_approval_for_another_identity_is_not_honored() -> None:
    p = approving(None, 1, 2)
    mine = pending(p, 1, trash(1), at(1))
    approve(p, mine, 1, at(2))
    theirs = pending(p, 2, trash(1), at(3))
    assert theirs != mine
    record = p.approval(theirs)
    assert record
    assert (record.grant, record.agent) == (2, agent(2))


def test_approvals_expire_at_their_original_deadline() -> None:
    p = approving()
    deadline = at(p.limits.approval_ttl)
    shown = pending(p, 1, trash(1), at(0))
    assert p.approvals[0].expires == deadline
    approve(p, shown, 1, deadline - 1)
    assert pending(p, 1, trash(1), deadline) != shown
    short = approving(Limits(approval_ttl=7_000))
    pending(short, 1, trash(1), at(0))
    assert short.approvals[0].expires == at(7_000)


def test_an_expired_pending_approval_cannot_be_answered() -> None:
    p = approving()
    shown = pending(p, 1, trash(1), at(0))
    for answer in (approve, deny):
        with fails(A.APPROVAL_EXPIRED):
            answer(p, shown, 1, at(p.limits.approval_ttl))


def test_a_denied_approval_denies_identical_requests_until_it_expires() -> None:
    p = approving()
    shown = pending(p, 1, trash(1), at(0))
    deny(p, shown, 1, at(1))
    assert state(p, shown) is ApprovalState.DENIED
    with fails(A.APPROVAL_NOT_PENDING):
        approve(p, shown, 1, at(2))
    assert check(p, 1, trash(1), at(2)) is ReasonCode.APPROVAL_DENIED
    assert pending(p, 1, trash(1), at(p.limits.approval_ttl)) != shown
    assert p.approval(shown) is None


def test_the_kill_switch_voids_approvals_permanently() -> None:
    p = approving()
    waiting, approved = (pending(p, 1, trash(byte), at(1)) for byte in (1, 2))
    approve(p, approved, 2, at(2))
    p.set_kill_switch(True)
    assert p.approvals == []
    assert check(p, 1, trash(2), at(3)) is ReasonCode.KILL_SWITCH_ENGAGED
    with fails(A.KILL_SWITCH_ENGAGED):
        approve(p, waiting, 1, at(3))
    p.set_kill_switch(False)
    assert pending(p, 1, trash(2), at(4)) not in (approved, waiting)


def test_revocation_removes_only_the_revoked_records_approvals() -> None:
    p = approving(None, 1, 2)
    inspect = Capability.ENTRIES_INSPECT
    grant(p, 1, inspect, hour(requires_approval=True))
    mine, theirs = (pending(p, n, trash(1), at(1)) for n in (1, 2))
    other = pending(p, 1, Request(inspect, existing("rec1"), approval=context(3)), at(1))
    assert [a.grant for a in p.approvals if a.id == other] == [3]
    p.revoke_grant(GrantId(1))
    assert [a.id for a in p.approvals] == [theirs, other]
    assert mine not in [a.id for a in p.approvals]
    assert check(p, 1, trash(1), at(3)) is ReasonCode.GRANT_REVOKED
    p.revoke_identity(agent(2))
    assert [a.id for a in p.approvals] == [other]
    with fails(A.UNKNOWN_APPROVAL):
        approve(p, theirs, 1, at(4))


def test_asking_takes_no_use_and_the_approved_use_counts() -> None:
    p = approving(None, 1, max_uses=1)
    shown = pending(p, 1, trash(1), at(1))
    pending(p, 1, trash(1), at(2))
    assert [g.uses_remaining for g in p.grants] == [1]
    approve(p, shown, 1, at(3))
    assert allowed(p, 1, trash(1), at(4))
    assert check(p, 1, trash(1), at(5)) is ReasonCode.USES_EXHAUSTED


def test_an_allow_removes_every_approval_for_its_digest() -> None:
    p = approving()
    shown = pending(p, 1, trash(1), at(1))
    approve(p, shown, 1, at(2))
    # A direct grant appears and allows the same operation.
    direct = grant(p, 1, TRASH, hour())
    assert check(p, 1, trash(1), at(3)) == direct
    assert p.approvals == []
    p.revoke_grant(direct)
    pending(p, 1, trash(1), at(4))


def test_asking_takes_rate_slots() -> None:
    p = approving(Limits(max_calls_per_window=3))
    for _ in range(3):
        pending(p, 1, trash(1), at(1))
    assert check(p, 1, trash(1), at(1)) is ReasonCode.RATE_LIMIT


def test_an_approval_survives_a_limit_denial() -> None:
    p = approving(Limits(max_calls_per_window=2))
    shown = pending(p, 1, trash(1), at(0))
    approve(p, shown, 1, at(1))
    pending(p, 1, trash(2), at(1))
    assert check(p, 1, trash(1), at(2)) is ReasonCode.RATE_LIMIT
    assert state(p, shown) is ApprovalState.APPROVED
    assert uses(p) == 0
    assert check(p, 1, trash(1), at(1 + p.limits.rate_window)) == 1


def test_approval_records_per_identity_are_bounded_whatever_their_state() -> None:
    p = approving(Limits(max_pending_approvals=2), 1, 2)
    first, second = (pending(p, 1, trash(byte), at(1)) for byte in (1, 2))
    approve(p, first, 1, at(2))
    deny(p, second, 2, at(2))
    assert check(p, 1, trash(3), at(3)) is ReasonCode.PENDING_APPROVAL_LIMIT
    pending(p, 2, trash(3), at(3))
    assert sum(a.agent == agent(1) for a in p.approvals) == 2


def test_concurrency_applies_to_approval_requiring_grants() -> None:
    p = approving(Limits(max_concurrent_calls=1))
    grant(p, 1, STATUS_CAPABILITY, hour())
    call = start(p, 1, STATUS, at(1))
    assert check(p, 1, trash(1), at(1)) is ReasonCode.CONCURRENCY_LIMIT
    assert p.approvals == []
    p.gate(agent(1)).finish_call(call)
    pending(p, 1, trash(1), at(1))
