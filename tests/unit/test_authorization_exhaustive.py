"""Exhaustive check over a small state space against an independent oracle.

``decide`` must allow if and only if a current, matching grant exists (and,
where required, an approval for the exact operation), and ask for approval if
and only if only the approval is missing.
"""

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import product
from typing import Literal

from lorexisvault.authorization.model import (
    Allow,
    ApprovalRequired,
    Capability,
    Identity,
    Request,
)
from lorexisvault.authorization.policy import AdminError, Policy
from lorexisvault.authorization.text import agent_id

from .agents import (
    NEW,
    agent,
    at,
    context,
    dests,
    empty,
    existing,
    hour,
    identity,
    params,
    refs,
    tags,
)

NOW = at(5_000)
LIST, INSPECT = Capability.ENTRIES_LIST, Capability.ENTRIES_INSPECT
USE, UPDATE = Capability.CREDENTIAL_USE, Capability.ENTRIES_UPDATE
CAPABILITIES = (LIST, INSPECT, USE, UPDATE)
STRANGER = agent_id(b"\x77" * 16)
BOTH = (False, True)
type IdentityState = Literal["active", "revoked", "expired", "missing", "killed", "other"]
type Kind = Literal["allow", "deny", "approval"]


@dataclass(frozen=True)
class G:
    """A grant to try."""

    capability: Capability
    revoked: bool
    expired: bool
    max_one_use: bool
    entry_selector: bool
    tag_selector: bool
    approval: bool
    params: str | None
    """``None`` for any, otherwise the allowed names."""


@dataclass(frozen=True)
class R:
    """A request to try."""

    capability: Capability
    entry: str | None
    destination: str | None
    filter: bool
    context: bool
    resulting: str | None
    param: str | None


def grants(capability: Capability) -> Iterator[G]:
    allowed = (None, "title", "title tags") if capability is UPDATE else (None,)
    for *flags, names in product(*[BOTH] * 6, allowed):
        yield G(capability, *flags, names)  # type: ignore[call-arg, arg-type]


def requests(capability: Capability) -> Iterator[R]:
    update = capability is UPDATE
    for entry, destination, filtered, with_context, resulting, param in product(
        (None, "selected", "other", "new"),
        (None, "allowed") if update else (None, "allowed", "other"),
        (False,) if update else BOTH,
        BOTH,
        (None, "same", "retagged") if update else (None,),
        (None, "title", "tags") if update else (None,),
    ):
        yield R(capability, entry, destination, filtered, with_context, resulting, param)


def build(state: IdentityState, g: G) -> Policy | None:
    """The policy, or ``None`` if the grant is rejected."""
    p = empty()
    expires = NOW if state == "expired" else None
    p.add_identity(Identity(agent(1), identity(1).display_name, at(0), expires))
    p.add_identity(identity(2))
    constraints = hour(
        expires=NOW if g.expired else at(3_600_000),
        max_uses=1 if g.max_one_use else None,
        entries=refs("selected") if g.entry_selector else None,
        tags=tags("work") if g.tag_selector else None,
        destinations=dests("https://allowed.example") if g.capability is USE else None,
        requires_approval=g.approval,
        parameters=params(*g.params.split()) if g.params else None,
    )
    try:
        grant = p.add_grant(agent(2 if state == "other" else 1), g.capability, constraints, at(0))
    except AdminError:
        assert g.params == "title tags"
        assert not g.approval
        return None
    assert g.params != "title tags" or g.approval
    if g.revoked:
        p.revoke_grant(grant)
    if state == "revoked":
        p.revoke_identity(agent(1))
    if state == "killed":
        p.set_kill_switch(True)
    return p


FACTS = {
    None: None,
    "selected": existing("selected", "work"),
    "other": existing("other"),
    "new": NEW,
}


def request(r: R) -> Request:
    stored = FACTS[r.entry]
    resulting = None
    if r.resulting:
        resulting = stored or existing("selected")
        if r.resulting == "retagged" and stored:
            resulting = type(stored)(stored.reference, tags("moved"))
    return Request(
        r.capability,
        stored,
        resulting,
        result_filter=r.filter,
        destination=next(iter(dests(f"https://{r.destination}.example")))
        if r.destination
        else None,
        parameters=params(r.param) if r.param else frozenset(),
        approval=context(1) if r.context else None,
    )


def covered(g: G, reference: str | None, work: bool) -> bool:
    return (not g.entry_selector or reference == "selected") and (not g.tag_selector or work)


def permitted(g: G, r: R) -> bool:
    """Everything except uses and approval, for an active identity, written
    without reference to the engine's code."""
    if g.revoked or g.expired or g.capability is not r.capability:
        return False
    listing = r.capability is LIST
    selectors = g.entry_selector or g.tag_selector
    if listing and selectors and not r.filter:
        return False
    reference = r.entry if r.entry in ("selected", "other") else None
    work = r.entry == "selected"
    if r.entry is None:
        if not (listing and (not selectors or r.filter)):
            return False
    elif (r.entry == "new" and not listing) or not covered(g, reference, work):
        return False
    if r.capability is UPDATE:
        if r.resulting is None:
            return False
        changed = r.resulting == "retagged"
        if not covered(g, reference, work and not changed):
            return False
        names_tags = r.param == "tags"
        if (changed or names_tags) and not (names_tags and g.params == "title tags"):
            return False
        if g.params == "title" and names_tags:
            return False
    return r.destination == ("allowed" if r.capability is USE else None)


def run(state: IdentityState, g: G, r: R, approve: bool, counts: Counter[str]) -> bool:
    """Compare two decisions, with an optional approval between, to the oracle."""
    p = build(state, g)
    if p is None:
        return False
    gate = p.gate(STRANGER if state == "missing" else agent(1))
    asked = request(r)
    base = state == "active" and permitted(g, r)
    uses, approved = 0, False
    for step in range(2):
        expected: Kind
        if not base or (g.max_one_use and uses) or (g.approval and not r.context):
            expected = "deny"
        elif g.approval and not approved:
            expected = "approval"
        else:
            expected, approved = "allow", False
            uses += 1
        decision = gate.decide(asked, NOW)
        kind: Kind = "deny"
        if isinstance(decision, Allow):
            kind = "allow"
            record = p.grant(decision.grant)
            assert record
            assert (record.agent, record.capability) == (gate.agent, r.capability)
            assert not record.revoked
            gate.finish_call(decision.call)
        elif isinstance(decision, ApprovalRequired):
            kind = "approval"
            if approve and step == 0:
                p.approve(decision.approval, decision.digest, NOW)
                approved = True
        assert kind == expected, (step, state, g, r, approve)
        counts[kind] += 1
    counts["checked"] += 1
    return base


def test_decide_matches_the_oracle_exhaustively() -> None:
    counts: Counter[str] = Counter()
    interesting = []
    for capability in CAPABILITIES:
        tried = list(requests(capability))
        for g in grants(capability):
            for r, approve in product(tried, BOTH if g.approval else (False,)):
                if run("active", g, r, approve, counts):
                    interesting.append((g, r, approve))
            # A sample of requests for every other capability is denied.
            for other in CAPABILITIES:
                if other is not capability:
                    sample = R(other, "selected", "allowed", True, True, "same", None)
                    assert not run("active", g, sample, False, counts)
    # Every request that the active identity could make is denied in every
    # other identity state.
    states: tuple[IdentityState, ...] = ("revoked", "expired", "missing", "killed", "other")
    for state, (g, r, approve) in product(states, interesting):
        assert not run(state, g, r, approve, counts)
    # An engine that always denies cannot pass.
    assert counts["allow"] > 300
    assert counts["approval"] > 300
    assert counts["checked"] > 10_000
