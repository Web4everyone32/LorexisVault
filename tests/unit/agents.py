"""Shared fixtures for the authorization tests. All data is synthetic."""

from collections.abc import Iterable

from lorexisvault.authorization.destination import Destination
from lorexisvault.authorization.model import (
    Allow,
    ApprovalContext,
    ApprovalRequired,
    CallToken,
    Capability,
    Constraints,
    Deny,
    EntryFacts,
    Identity,
    Limits,
    ReasonCode,
    Request,
)
from lorexisvault.authorization.policy import Policy
from lorexisvault.authorization.text import (
    AgentId,
    ApprovalId,
    Category,
    DisplayName,
    EntryRef,
    GrantId,
    OperationDescription,
    ParameterName,
    Tag,
    agent_id,
    instance_id,
    operation_digest,
)

T0 = 1_700_000_000_000
HOUR = 3_600_000
type Outcome = GrantId | ReasonCode | ApprovalId


def at(offset: int) -> int:
    return T0 + offset


def instance(n: int) -> bytes:
    return bytes([n]) * 16


def agent(n: int) -> AgentId:
    return agent_id(bytes([n]) + b"\x5a" * 15)


def identity(n: int, expires: int | None = None) -> Identity:
    return Identity(agent(n), DisplayName(f"Synthetic agent {n}"), at(0), expires)


def empty(limits: Limits | None = None, n: int = 1, *, kill_switch: bool = False) -> Policy:
    return Policy(limits or Limits(), instance_id(instance(n)), kill_switch=kill_switch)


def policy(limits: Limits | None = None, n: int = 1) -> Policy:
    """A policy with agents 1 and 2."""
    made = empty(limits, n)
    made.add_identity(identity(1))
    made.add_identity(identity(2))
    return made


def tags(*values: str) -> frozenset[Tag]:
    return frozenset(map(Tag, values))


def categories(*values: str) -> frozenset[Category]:
    return frozenset(map(Category, values))


def refs(*values: str) -> frozenset[EntryRef]:
    return frozenset(map(EntryRef, values))


def params(*values: str) -> frozenset[ParameterName]:
    return frozenset(map(ParameterName, values))


def dests(*values: str) -> frozenset[Destination]:
    return frozenset(map(Destination.parse, values))


def hour(
    *,
    expires: int = at(HOUR),
    entries: Iterable[EntryRef] | None = None,
    tags: Iterable[Tag] | None = None,
    categories: Iterable[Category] | None = None,
    destinations: Iterable[Destination] | None = None,
    parameters: Iterable[ParameterName] | None = None,
    **rest: object,
) -> Constraints:
    """Constraints that expire one hour after ``T0``."""

    def members[T](values: Iterable[T] | None) -> frozenset[T] | None:
        return None if values is None else frozenset(values)

    return Constraints(
        expires=expires,
        entries=members(entries),
        tags=members(tags),
        categories=members(categories),
        destinations=members(destinations),
        parameters=members(parameters),
        **rest,  # type: ignore[arg-type]
    )


def grant(p: Policy, n: int, capability: Capability, constraints: Constraints) -> GrantId:
    return p.add_grant(agent(n), capability, constraints, at(0))


def existing(reference: str, *labels: str, category: str | None = None) -> EntryFacts:
    return EntryFacts(EntryRef(reference), tags(*labels), Category(category) if category else None)


NEW = EntryFacts(None)


def digest(byte: int) -> bytes:
    return bytes([byte]) * 32


def context(byte: int, description: str | None = None) -> ApprovalContext:
    text = description or f"Synthetic operation {byte}"
    return ApprovalContext(operation_digest(digest(byte)), OperationDescription(text))


STATUS = Request(Capability.VAULT_STATUS)


def check(p: Policy, n: int, request: Request, now: int) -> Outcome:
    """Decide, finish an allowed call at once, and return what matters."""
    gate = p.gate(agent(n))
    match gate.decide(request, now):
        case Allow(grant=allowed, call=call):
            gate.finish_call(call)
            return allowed
        case Deny(reason=reason):
            return reason
        case ApprovalRequired(approval=approval):
            return approval


def start(p: Policy, n: int, request: Request, now: int) -> CallToken:
    """Decide and keep the call, which must be allowed."""
    decision = p.gate(agent(n)).decide(request, now)
    assert isinstance(decision, Allow), decision
    return decision.call


def pending(p: Policy, n: int, request: Request, now: int) -> ApprovalId:
    outcome = check(p, n, request, now)
    assert isinstance(outcome, ApprovalId), outcome
    return outcome


def allowed(p: Policy, n: int, request: Request, now: int) -> bool:
    return isinstance(check(p, n, request, now), int)
