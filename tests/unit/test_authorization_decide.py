"""Deny-by-default decisions. Each denial is paired with a positive control."""

from dataclasses import replace

import pytest

from lorexisvault.authorization.model import (
    TIME_MAX,
    Allow,
    ApprovalRequired,
    CallToken,
    Capability,
    Deny,
    EntryFacts,
    EntryField,
    Limits,
    ReasonCode,
    Request,
)
from lorexisvault.authorization.policy import AdminErrorKind, Policy
from lorexisvault.authorization.text import GrantId, agent_id, operation_digest
from tests.helpers import fails

from .agents import (
    NEW,
    STATUS,
    T0,
    agent,
    allowed,
    at,
    categories,
    check,
    context,
    dests,
    digest,
    empty,
    existing,
    grant,
    hour,
    identity,
    params,
    pending,
    policy,
    refs,
    start,
    tags,
)

R = ReasonCode
LIST, SEARCH = Capability.ENTRIES_LIST, Capability.ENTRIES_SEARCH
INSPECT, TRASH = Capability.ENTRIES_INSPECT, Capability.ENTRIES_TRASH
CREATE, UPDATE = Capability.ENTRIES_CREATE, Capability.ENTRIES_UPDATE
GENERATE, USE = Capability.GENERATE_PASSWORD, Capability.CREDENTIAL_USE
VAULT = Capability.VAULT_STATUS
HOST, TAGS = EntryField.HOST, EntryField.TAGS
STRANGER = agent_id(b"\x63" + b"\x11" * 15)


def fields(*values: EntryField) -> frozenset[EntryField]:
    return frozenset(values)


def finish(p: Policy, n: int, call: CallToken) -> None:
    p.gate(agent(n)).finish_call(call)


def proceed(p: Policy, n: int, call: CallToken, now: int) -> None:
    p.gate(agent(n)).revalidate(call, now)


def test_unknown_identity_and_missing_grant_are_denied() -> None:
    p = policy()
    assert p.gate(STRANGER).decide(STATUS, at(1)) == Deny(R.UNKNOWN_IDENTITY)
    assert check(p, 1, STATUS, at(1)) is R.NO_GRANT
    assert check(p, 1, STATUS, at(1)) is R.NO_GRANT
    assert grant(p, 1, VAULT, hour()) == check(p, 1, STATUS, at(1))
    # The grant names one capability for one identity only.
    assert check(p, 1, Request(LIST), at(1)) is R.NO_GRANT
    assert check(p, 2, STATUS, at(1)) is R.NO_GRANT


def test_identity_validity_period_is_enforced_at_its_boundaries() -> None:
    p = empty()
    p.add_identity(identity(1, at(1_000)))
    assert check(p, 1, STATUS, T0 - 1) is R.IDENTITY_NOT_YET_VALID
    grant(p, 1, VAULT, hour())
    assert allowed(p, 1, STATUS, at(999))
    assert check(p, 1, STATUS, at(1_000)) is R.IDENTITY_EXPIRED


def test_revoked_identity_is_denied_on_the_next_decision() -> None:
    p = policy()
    grant(p, 1, VAULT, hour())
    assert allowed(p, 1, STATUS, at(1))
    p.revoke_identity(agent(1))
    assert check(p, 1, STATUS, at(2)) is R.IDENTITY_REVOKED
    with fails(AdminErrorKind.IDENTITY_EXISTS):
        p.add_identity(identity(1))


def test_grant_expiry_and_revocation_apply_at_once() -> None:
    p = policy()
    first = grant(p, 1, VAULT, hour(expires=at(10_000)))
    assert check(p, 1, STATUS, at(9_999)) == first
    assert check(p, 1, STATUS, at(10_000)) is R.GRANT_EXPIRED
    p = policy()
    first = grant(p, 1, VAULT, hour())
    assert check(p, 1, STATUS, at(1)) == first
    p.revoke_grant(first)
    assert check(p, 1, STATUS, at(2)) is R.GRANT_REVOKED


def test_kill_switch_denies_everything_until_cleared() -> None:
    p = policy()
    grant(p, 1, VAULT, hour())
    grant(p, 2, LIST, hour())
    p.set_kill_switch(True)
    assert check(p, 1, STATUS, at(1)) is R.KILL_SWITCH_ENGAGED
    assert check(p, 2, Request(LIST), at(1)) is R.KILL_SWITCH_ENGAGED
    # The identity check comes first.
    assert p.gate(STRANGER).decide(STATUS, at(1)) == Deny(R.UNKNOWN_IDENTITY)
    p.set_kill_switch(False)
    assert check(p, 1, STATUS, at(2)) == 1
    disabled = empty(kill_switch=True)
    disabled.add_identity(identity(1))
    grant(disabled, 1, VAULT, hour())
    assert check(disabled, 1, STATUS, at(1)) is R.KILL_SWITCH_ENGAGED


def test_single_entry_capabilities_require_an_existing_entry() -> None:
    for capability in (INSPECT, TRASH, UPDATE, USE):
        p = policy()
        target = dests("https://a.example") if capability is USE else None
        grant(p, 1, capability, hour(destinations=target))
        request = Request(capability, destination=next(iter(target)) if target else None)
        assert check(p, 1, request, at(1)) is R.ENTRY_REQUIRED
        assert check(p, 1, replace(request, entry=NEW), at(1)) is R.ENTRY_REQUIRED
        stored = existing("rec1")
        resulting = stored if capability is UPDATE else None
        assert allowed(p, 1, replace(request, entry=stored, resulting=resulting), at(1))
    # Creating and generating may name an entry that does not exist yet.
    for capability in (CREATE, GENERATE):
        p = policy()
        grant(p, 1, capability, hour())
        assert allowed(p, 1, Request(capability, NEW), at(1))


def test_create_must_not_name_an_existing_entry() -> None:
    p = policy()
    grant(p, 1, CREATE, hour())
    assert check(p, 1, Request(CREATE, existing("rec1")), at(1)) is R.INVALID_REQUEST
    assert allowed(p, 1, Request(CREATE, NEW), at(1))


def test_entry_reference_selector() -> None:
    p = policy()
    grant(p, 1, INSPECT, hour(entries=refs("rec1", "rec2")))
    assert allowed(p, 1, Request(INSPECT, existing("rec2")), at(1))
    for other in ("rec3", "REC1", "rec10", "rec"):
        assert check(p, 1, Request(INSPECT, existing(other)), at(1)) is R.ENTRY_NOT_ALLOWED
    # A create never matches a reference selector.
    grant(p, 1, CREATE, hour(entries=refs("rec1")))
    assert check(p, 1, Request(CREATE, NEW), at(1)) is R.ENTRY_NOT_ALLOWED
    assert check(p, 1, Request(CREATE), at(1)) is R.ENTRY_REQUIRED


def test_generate_password_under_selectors_needs_entry_facts() -> None:
    p = policy()
    grant(p, 1, GENERATE, hour(tags=tags("work")))
    assert check(p, 1, Request(GENERATE), at(1)) is R.ENTRY_REQUIRED
    assert allowed(p, 1, Request(GENERATE, existing("rec1", "work")), at(1))


def test_tag_and_category_selectors() -> None:
    p = policy()
    grant(p, 1, TRASH, hour(tags=tags("work", "shared")))
    assert allowed(p, 1, Request(TRASH, existing("rec1", "home", "shared")), at(1))
    for labels in ((), ("home",), ("Work",), ("work ",)):
        assert check(p, 1, Request(TRASH, existing("rec1", *labels)), at(1)) is R.TAG_NOT_ALLOWED
    p = policy()
    grant(p, 1, TRASH, hour(categories=categories("Logins")))
    assert allowed(p, 1, Request(TRASH, existing("rec1", category="Logins")), at(1))
    for category in ("logins", None):
        request = Request(TRASH, existing("rec1", category=category))
        assert check(p, 1, request, at(1)) is R.CATEGORY_NOT_ALLOWED


def test_selectors_combine_with_and_across_kinds() -> None:
    p = policy()
    constraints = hour(entries=refs("rec1"), tags=tags("work"), categories=categories("Logins"))
    allowing = p.grant(grant(p, 1, INSPECT, constraints))
    assert allowing
    full = existing("rec1", "work", category="Logins")
    for facts, outcome in (
        (full, allowing.id),
        (existing("rec1", category="Logins"), R.TAG_NOT_ALLOWED),
        (existing("rec1", "work"), R.CATEGORY_NOT_ALLOWED),
    ):
        assert check(p, 1, Request(INSPECT, facts), at(1)) == outcome
    assert allowing.covers_entry(full)
    assert not allowing.covers_entry(existing("rec1"))


@pytest.mark.parametrize("capability", [LIST, SEARCH])
def test_results_under_entry_selectors_need_the_filter_promise(capability: Capability) -> None:
    p = policy()
    first = grant(p, 1, capability, hour(tags=tags("work")))
    # Entry facts do not replace the promise: the engine never sees results.
    for facts in (None, existing("rec1", "work")):
        assert check(p, 1, Request(capability, facts), at(1)) is R.ENTRY_REQUIRED
        assert check(p, 1, Request(capability, facts, result_filter=True), at(1)) == first
    allowing = p.gate(agent(1)).grant(first)
    assert allowing
    assert allowing.covers_entry(existing("a", "work"))
    assert not allowing.covers_entry(existing("b", "home"))
    # A gate shows only its own identity's grants.
    assert p.gate(agent(2)).grant(first) is None
    p = policy()
    grant(p, 1, capability, hour())
    assert allowed(p, 1, Request(capability), at(1))
    grant(p, 1, INSPECT, hour(tags=tags("work")))
    assert check(p, 1, Request(INSPECT, result_filter=True), at(1)) is R.ENTRY_REQUIRED


@pytest.mark.parametrize(
    ("capability", "name", "reason"),
    [(SEARCH, "searched", R.SEARCH_FIELD_NOT_ALLOWED), (LIST, "fields", R.FIELD_NOT_ALLOWED)],
)
def test_only_granted_fields_are_searched_or_returned(
    capability: Capability, name: str, reason: ReasonCode
) -> None:
    def naming(*values: EntryField) -> Request:
        return Request(capability, **{name: fields(*values)})  # type: ignore[arg-type]

    p = policy()
    grant(p, 1, capability, hour())
    grant(p, 2, capability, hour(fields=fields(HOST)))
    assert allowed(p, 1, naming(), at(1))
    assert check(p, 1, naming(HOST), at(1)) is reason
    assert allowed(p, 2, naming(HOST), at(1))
    assert check(p, 2, naming(HOST, TAGS), at(1)) is reason


def test_searched_fields_need_a_search() -> None:
    p = policy()
    grant(p, 1, LIST, hour(fields=fields(HOST)))
    assert check(p, 1, Request(LIST, searched=fields(HOST)), at(1)) is R.INVALID_REQUEST


def test_grants_are_never_combined() -> None:
    p = policy()
    grant(p, 1, INSPECT, hour(entries=refs("rec1")))
    grant(p, 1, INSPECT, hour(entries=refs("rec2"), fields=fields(HOST)))
    request = Request(INSPECT, existing("rec1"), fields=fields(HOST))
    assert not allowed(p, 1, request, at(1))
    both = grant(p, 1, INSPECT, hour(entries=refs("rec1"), fields=fields(HOST)))
    assert check(p, 1, request, at(1)) == both


def update(stored: EntryFacts, resulting: EntryFacts | None, *names: str) -> Request:
    return Request(UPDATE, stored, resulting, parameters=params(*names))


def test_parameter_constraints_are_enforced() -> None:
    entry = existing("rec1")
    p = policy()
    grant(p, 1, UPDATE, hour(parameters=params("title", "url")))
    assert allowed(p, 1, update(entry, entry, "title"), at(1))
    refused = update(entry, entry, "title", "username")
    assert check(p, 1, refused, at(1)) is R.PARAMETER_NOT_ALLOWED
    # An empty parameter set allows no parameters.
    p = policy()
    grant(p, 1, UPDATE, hour(parameters=[]))
    assert allowed(p, 1, update(entry, entry), at(1))
    assert check(p, 1, update(entry, entry, "title"), at(1)) is R.PARAMETER_NOT_ALLOWED


def use(entry: str | None, destination: str | None) -> Request:
    target = next(iter(dests(destination))) if destination else None
    return Request(USE, existing(entry) if entry else None, destination=target)


def test_credential_use_matches_the_exact_destination_only() -> None:
    p = policy()
    grant(p, 1, USE, hour(destinations=dests("https://api.example.com")))
    for same in ("https://api.example.com", "https://api.example.com:443"):
        assert allowed(p, 1, use("rec1", same), at(1))
    for near_miss in (
        "https://sub.api.example.com",
        "https://example.com",
        "https://api.example.com:8443",
        "http://api.example.com",
        "http://api.example.com:443",
        "https://api.example.com.evil.example",
        "https://api-example.com",
        "https://api.example.co",
        "https://xn--api-example-xyz.com",
    ):
        assert check(p, 1, use("rec1", near_miss), at(1)) is R.DESTINATION_NOT_ALLOWED
    assert check(p, 1, use("rec1", None), at(1)) is R.DESTINATION_REQUIRED
    assert check(p, 1, use(None, "https://api.example.com"), at(1)) is R.ENTRY_REQUIRED
    # No other capability accepts a destination.
    grant(p, 1, INSPECT, hour())
    elsewhere = replace(use("rec1", "https://api.example.com"), capability=INSPECT)
    assert check(p, 1, elsewhere, at(1)) is R.DESTINATION_NOT_ALLOWED


def test_credential_grants_are_cross_products_so_pairings_need_separate_grants() -> None:
    hosts = {"github": "https://github.example", "partner": "https://partner.example"}
    p = policy()
    grant(p, 1, USE, hour(entries=refs(*hosts), destinations=dests(*hosts.values())))
    crossed = use("github", hosts["partner"])
    assert allowed(p, 1, crossed, at(1))
    p = policy()
    for entry, host in hosts.items():
        grant(p, 1, USE, hour(entries=refs(entry), destinations=dests(host)))
    assert allowed(p, 1, use("github", hosts["github"]), at(1))
    assert not allowed(p, 1, crossed, at(1))


def test_max_uses_are_counted_and_exhausted_grants_do_not_mask_others() -> None:
    p = policy()
    grant(p, 1, VAULT, hour(max_uses=2))
    assert [check(p, 1, STATUS, at(t)) for t in (1, 2, 3)] == [1, 1, R.USES_EXHAUSTED]
    assert p.grants[0].uses_remaining == 0
    grant(p, 1, VAULT, hour())
    assert check(p, 1, STATUS, at(4)) == 2


def test_the_reported_reason_comes_from_the_grant_that_got_furthest() -> None:
    p = policy()
    request = Request(INSPECT, existing("rec1"))
    p.revoke_grant(grant(p, 1, INSPECT, hour()))
    assert check(p, 1, request, at(1)) is R.GRANT_REVOKED
    grant(p, 1, INSPECT, hour(expires=at(100)))
    grant(p, 1, INSPECT, hour(entries=refs("rec9")))
    assert check(p, 1, request, at(200)) is R.ENTRY_NOT_ALLOWED


def test_a_direct_grant_is_preferred_over_one_needing_approval() -> None:
    p = policy()
    grant(p, 1, VAULT, hour(requires_approval=True))
    assert check(p, 1, STATUS, at(1)) is R.OPERATION_DIGEST_REQUIRED
    direct = grant(p, 1, VAULT, hour())
    assert check(p, 1, STATUS, at(1)) == direct


def test_decisions_are_deterministic() -> None:
    requests = (
        (1, STATUS),
        (1, Request(LIST)),
        (1, Request(LIST, result_filter=True)),
        (2, STATUS),
    )

    def run() -> list[object]:
        p = policy()
        grant(p, 1, VAULT, hour(max_uses=3))
        grant(p, 1, LIST, hour(tags=tags("work")))
        return [check(p, *requests[step % 4], at(step)) for step in range(12)]

    assert run() == run()


def test_denials_and_reprs_carry_no_request_data() -> None:
    p = policy()
    constraints = hour(
        destinations=dests("https://synthetic-allowed.example"),
        tags=tags("synthetic-tag-value"),
        categories=categories("synthetic-category"),
        entries=refs("synthetic_entry_ref"),
        parameters=params("synthetic_param"),
        requires_approval=True,
    )
    grant(p, 1, USE, constraints)
    facts = existing("synthetic_entry_ref", "synthetic-tag-value", category="synthetic-category")
    asked = replace(use("x", "https://synthetic-allowed.example"), entry=facts, approval=context(7))
    (elsewhere,) = dests("https://synthetic-denied.example")
    refused = replace(asked, destination=elsewhere, parameters=params("synthetic_param"))
    gate = p.gate(agent(1))
    denied, approval = gate.decide(refused, at(1)), gate.decide(asked, at(1))
    assert denied == Deny(R.DESTINATION_NOT_ALLOWED)
    assert isinstance(approval, ApprovalRequired)
    for value in (denied, approval, refused, p.grants, p, p.export_state()):
        assert "synthetic" not in repr(value)
        assert "example" not in repr(value)
    assert repr(digest(7))[2:-1] not in repr(approval)


# ----- Updates ---------------------------------------------------------------


def test_updates_need_resulting_facts_for_the_same_entry() -> None:
    p = policy()
    grant(p, 1, UPDATE, hour())
    bank = existing("bank")
    for resulting, outcome in (
        (None, R.RESULTING_ENTRY_REQUIRED),
        (existing("other"), R.RESULTING_ENTRY_MISMATCH),
        (NEW, R.RESULTING_ENTRY_MISMATCH),
        (bank, 1),
    ):
        assert check(p, 1, update(bank, resulting, "title"), at(1)) == outcome
    # Resulting facts make no sense on other capabilities.
    grant(p, 1, TRASH, hour())
    assert check(p, 1, Request(TRASH, bank, bank), at(1)) is R.INVALID_REQUEST


def test_an_unrestricted_update_grant_cannot_retag() -> None:
    p = policy()
    grant(p, 1, UPDATE, hour())
    private, shared = existing("bank", "private"), existing("bank", "agent-ok")
    for request in (
        # The escalation: move an entry into the scope of a credential grant.
        update(private, shared, "tags"),
        # Changing tags without naming the parameter.
        update(private, shared),
        # Naming it without a change.
        update(private, private, "tags"),
        update(existing("bank"), existing("bank", category="Shared"), "category"),
    ):
        assert check(p, 1, request, at(1)) is R.RETAG_NOT_ALLOWED


def approved(p: Policy, request: Request, byte: int) -> None:
    shown = pending(p, 1, request, at(1))
    p.approve(shown, operation_digest(digest(byte)), at(2))
    assert allowed(p, 1, request, at(3))


def test_retagging_needs_the_named_parameter_and_approval() -> None:
    p = policy()
    grant(p, 1, UPDATE, hour(parameters=params("tags"), requires_approval=True))
    before = existing("bank", "a")
    retag = update(before, existing("bank", "b"), "tags")
    approved(p, replace(retag, approval=context(1)), 1)
    # The parameter covers tags only, not category.
    recategorize = update(before, existing("bank", "a", category="Shared"), "tags")
    refused = replace(recategorize, approval=context(2))
    assert check(p, 1, refused, at(3)) is R.RETAG_NOT_ALLOWED


def test_the_grant_must_cover_stored_and_resulting_facts() -> None:
    p = policy()
    constraints = hour(
        tags=tags("work"), parameters=params("tags", "title"), requires_approval=True
    )
    grant(p, 1, UPDATE, constraints)
    work, home = existing("bank", "work"), existing("bank", "home")
    leaving = replace(update(work, home, "tags"), approval=context(1))
    assert check(p, 1, leaving, at(1)) is R.RESULTING_ENTRY_MISMATCH
    entering = replace(update(home, work, "tags"), approval=context(2))
    assert check(p, 1, entering, at(1)) is R.TAG_NOT_ALLOWED
    within = update(work, existing("bank", "work", "extra"), "tags")
    approved(p, replace(within, approval=context(3)), 3)


# ----- Concurrency and rate limits -------------------------------------------


def status_policy(limits: Limits | None = None, *agents: int, n: int = 1) -> Policy:
    p = policy(limits, n)
    for each in agents or (1,):
        grant(p, each, VAULT, hour())
    return p


def test_concurrency_is_capped_per_identity_and_released() -> None:
    p = status_policy(None, 1, 2)
    calls = [start(p, 1, STATUS, at(1)) for _ in range(4)]
    assert [call.seq for call in calls] == [1, 2, 3, 4]
    before = p.export_state()
    for _ in range(5):
        assert check(p, 1, STATUS, at(1)) is R.CONCURRENCY_LIMIT
    assert p.export_state() == before, "a limit denial changes no state"
    assert allowed(p, 2, STATUS, at(1))
    finish(p, 1, calls.pop())
    assert allowed(p, 1, STATUS, at(2))
    for call in calls:
        finish(p, 1, call)
        finish(p, 1, call)
    assert p.in_flight(agent(1)) == 0


def test_a_token_releases_only_its_own_call() -> None:
    p = status_policy(None, 1, 2)
    mine, _other = start(p, 1, STATUS, at(1)), start(p, 1, STATUS, at(1))
    theirs = start(p, 2, STATUS, at(1))
    finish(p, 1, theirs)
    assert [p.in_flight(agent(n)) for n in (1, 2)] == [2, 1]
    finish(p, 1, mine)
    assert p.in_flight(agent(1)) == 1


def test_a_token_from_another_instance_matches_nothing() -> None:
    a, b = status_policy(n=1), status_policy(n=2)
    from_a = start(a, 1, STATUS, at(1))
    assert start(b, 1, STATUS, at(1)).seq == from_a.seq == 1
    with fails(R.CALL_UNKNOWN):
        proceed(b, 1, from_a, at(2))
    finish(b, 1, from_a)
    assert b.in_flight(agent(1)) == 1


def test_the_last_use_goes_to_exactly_one_of_two_parallel_calls() -> None:
    p = policy()
    grant(p, 1, VAULT, hour(max_uses=1))
    start(p, 1, STATUS, at(1))
    assert check(p, 1, STATUS, at(1)) is R.USES_EXHAUSTED


def test_the_rate_window_is_sliding_and_exact() -> None:
    p = status_policy()
    assert all(allowed(p, 1, STATUS, at(second * 1_000)) for second in range(60))
    assert check(p, 1, STATUS, at(59_999)) is R.RATE_LIMIT
    assert allowed(p, 1, STATUS, at(60_000))
    assert check(p, 1, STATUS, at(60_999)) is R.RATE_LIMIT
    assert allowed(p, 1, STATUS, at(61_000))


def test_probing_takes_rate_slots_but_limit_denials_do_not() -> None:
    p = policy(Limits(max_calls_per_window=5))
    grant(p, 1, INSPECT, hour(tags=tags("work")))
    home, work = Request(INSPECT, existing("b", "home")), Request(INSPECT, existing("a", "work"))
    for _ in range(5):
        assert check(p, 1, home, at(1)) is R.TAG_NOT_ALLOWED
    # Limit errors do not reveal which probe would have matched.
    assert {check(p, 1, request, at(1)) for request in (work, home)} == {R.RATE_LIMIT}
    for _ in range(100):
        check(p, 1, home, at(2))
    ((_, log),) = p.export_state().rate_logs
    assert len(log) == 5
    assert allowed(p, 1, work, at(60_001))


def test_disabled_identities_take_no_rate_slot() -> None:
    p = status_policy(Limits(max_calls_per_window=1))
    p.set_kill_switch(True)
    for _ in range(3):
        assert check(p, 1, STATUS, at(1)) is R.KILL_SWITCH_ENGAGED
    p.set_kill_switch(False)
    assert allowed(p, 1, STATUS, at(1))


def test_rate_limits_are_per_identity_and_configurable() -> None:
    limits = Limits(max_calls_per_window=1, rate_window=10, max_concurrent_calls=1)
    p = status_policy(limits, 1, 2)
    call = start(p, 1, STATUS, at(0))
    assert check(p, 1, STATUS, at(0)) is R.CONCURRENCY_LIMIT, "concurrency comes before rate"
    finish(p, 1, call)
    assert check(p, 1, STATUS, at(9)) is R.RATE_LIMIT
    assert allowed(p, 2, STATUS, at(9))
    assert allowed(p, 1, STATUS, at(10))


def test_time_at_the_end_of_the_range() -> None:
    p = status_policy()
    for now in (TIME_MAX, 0, TIME_MAX + 5):
        assert check(p, 1, STATUS, now) is R.GRANT_EXPIRED
        assert p.clock == TIME_MAX
    p.prune(TIME_MAX)
    assert not allowed(p, 1, STATUS, TIME_MAX)


# ----- Calls in progress and the clock ---------------------------------------


def test_revalidate_stops_calls_in_progress() -> None:
    p = policy()
    first = grant(p, 1, VAULT, hour(expires=at(100), max_uses=1))
    call = start(p, 1, STATUS, at(1))
    # Taking the last use does not fail the call itself.
    proceed(p, 1, call, at(99))
    with fails(R.CALL_UNKNOWN):
        proceed(p, 2, call, at(99))
    with fails(R.GRANT_EXPIRED):
        proceed(p, 1, call, at(100))
    p.revoke_grant(first)
    with fails(R.GRANT_REVOKED):
        proceed(p, 1, call, at(100))
    p.revoke_identity(agent(1))
    with fails(R.IDENTITY_REVOKED):
        proceed(p, 1, call, at(100))


def test_a_kill_switch_toggle_interrupts_calls_in_progress() -> None:
    p = status_policy()
    call = start(p, 1, STATUS, at(1))
    p.set_kill_switch(True)
    with fails(R.KILL_SWITCH_ENGAGED):
        proceed(p, 1, call, at(2))
    p.set_kill_switch(False)
    with fails(R.CALL_INTERRUPTED):
        proceed(p, 1, call, at(2))
    proceed(p, 1, start(p, 1, STATUS, at(3)), at(3))


def test_finishing_one_call_leaves_the_other() -> None:
    p = status_policy()
    call, other = start(p, 1, STATUS, at(1)), start(p, 1, STATUS, at(1))
    finish(p, 1, other)
    proceed(p, 1, call, at(1))
    with fails(R.CALL_EXPIRED):
        proceed(p, 1, other, at(1))
    with fails(R.CALL_UNKNOWN):
        proceed(p, 1, CallToken(call.instance, 99), at(1))
    finish(p, 1, call)
    assert p.in_flight(agent(1)) == 0


def trash() -> Request:
    return Request(TRASH, existing("r"), approval=context(1))


def test_a_clock_that_moves_back_revives_nothing() -> None:
    p = policy()
    grant(p, 1, VAULT, hour(expires=at(10_000)))
    for now in (20_000, 9_000):
        assert check(p, 1, STATUS, at(now)) is R.GRANT_EXPIRED
    # An approval seen expired stays expired.
    p = policy()
    grant(p, 1, TRASH, hour(requires_approval=True))
    shown, seal = pending(p, 1, trash(), at(0)), operation_digest(digest(1))
    p.approve(shown, seal, at(1))
    with fails(AdminErrorKind.APPROVAL_EXPIRED):
        p.approve(shown, seal, at(400_000))
    assert not allowed(p, 1, trash(), at(299_000))
    # Going back does not free rate capacity: exactly 59 more calls fit.
    p = status_policy()
    assert all(allowed(p, 1, STATUS, at(1_000)) for _ in range(60))
    assert allowed(p, 1, STATUS, at(61_000))
    assert sum(allowed(p, 1, STATUS, at(1_001)) for _ in range(70)) == 59


def test_a_clock_that_jumps_ahead_stays_closed_until_reset() -> None:
    p = status_policy()
    grant(p, 1, TRASH, hour(requires_approval=True))
    shown = pending(p, 1, trash(), at(1))
    p.approve(shown, operation_digest(digest(1)), at(1))
    call = start(p, 1, STATUS, at(2))
    far = at(365 * 24 * 3_600_000)
    for now in (far, at(3)):
        assert check(p, 1, STATUS, now) is R.GRANT_EXPIRED
    with fails(AdminErrorKind.EXPIRY_NOT_IN_FUTURE):
        grant(p, 1, VAULT, hour())
    assert p.clock == far
    # The administrator confirms the time and recovers.
    p.reset_clock(at(3))
    assert p.clock == at(3)
    assert p.approvals == []
    # The excursion ended the call's lease, so the reset cannot revive it.
    with fails(R.CALL_EXPIRED):
        proceed(p, 1, call, at(3))
    assert check(p, 1, STATUS, at(4)) == 1
    pending(p, 1, trash(), at(4))


def test_the_clock_never_reads_behind_its_high_water_mark() -> None:
    p = policy()
    assert p.clock == 0
    for now in (50, 10):
        p.prune(at(now))
        assert p.clock == at(50)


def test_a_lease_ends_exactly_at_the_call_timeout() -> None:
    p = status_policy(Limits(max_concurrent_calls=1))
    call = start(p, 1, STATUS, at(1))
    proceed(p, 1, call, at(10_000))
    assert check(p, 1, STATUS, at(10_000)) is R.CONCURRENCY_LIMIT
    with fails(R.CALL_EXPIRED):
        proceed(p, 1, call, at(10_001))
    assert p.in_flight(agent(1)) == 0
    # The freed slot goes to a new call; the old one can never continue.
    start(p, 1, STATUS, at(10_001))
    with fails(R.CALL_EXPIRED):
        proceed(p, 1, call, at(10_001))
    finish(p, 1, call)
    assert p.in_flight(agent(1)) == 1


def test_a_clock_reset_bounds_leases_from_the_false_future() -> None:
    p = policy()
    grant(p, 1, VAULT, hour(expires=at(2_000_000)))
    start(p, 1, STATUS, at(1_000_000))
    p.reset_clock(at(5))
    assert p.in_flight(agent(1)) == 1, "its current step may still run"
    for now, count in ((10_004, 1), (10_005, 0)):
        p.prune(at(now))
        assert p.in_flight(agent(1)) == count


def test_exhausted_counters_deny() -> None:
    p = status_policy()
    grant(p, 1, TRASH, hour(requires_approval=True))
    state = p.export_state()
    full = (1 << 64) - 1
    restored = Policy.restore(
        Limits(),
        p.instance,
        replace(state, next_grant=full, next_call=full, next_approval=full),
    )
    assert check(restored, 1, STATUS, at(1)) is R.STATE_EXHAUSTED
    assert check(restored, 1, trash(), at(1)) is R.STATE_EXHAUSTED
    with fails(AdminErrorKind.ID_SPACE_EXHAUSTED):
        grant(restored, 1, VAULT, hour())
    used = replace(state.grants[0], uses=(1 << 32) - 1)
    worn = replace(state, grants=(used, *state.grants[1:]))
    assert check(Policy.restore(Limits(), p.instance, worn), 1, STATUS, at(1)) is R.STATE_EXHAUSTED


def test_an_allow_names_its_grant_and_call() -> None:
    p = status_policy()
    decision = p.gate(agent(1)).decide(STATUS, at(1))
    assert decision == Allow(GrantId(1), CallToken(p.instance, 1))
