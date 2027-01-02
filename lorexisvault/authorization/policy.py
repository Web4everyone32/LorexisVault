"""The authorization engine: deny by default, one grant per decision.

It performs no input or output and reads no clock. Callers supply the time,
random identifiers, and validated requests, so every decision is reproducible.
The rules are specified in ``docs/security/AGENT_AUTHORIZATION.md``.

Roles
    The administrator surface adds and revokes identities and grants, answers
    approvals, sets the kill switch, and recovers the clock. Those methods of
    :class:`Policy` must never be reachable by an agent. A server reaches
    decisions only through the :class:`AgentGate` of the one identity it
    authenticated. The separation is by interface inside one process, not a
    security boundary against code that holds the policy itself.

Time
    The policy keeps the latest time it has been given and never goes back
    behind it, so a clock that moves backwards revives nothing. A clock that
    jumps far ahead fails closed until :meth:`Policy.reset_clock`.

Several processes
    All processes must share one stored state under an exclusive lock held
    around load, decision, and save; :mod:`lorexisvault.authorization.store`
    does that. Each process picks one random instance identifier when it
    starts, and restores with it every time.

Calls in progress
    Calls are part of the state, so the concurrency limit counts those of every
    process, and a kill switch set by one interrupts the calls of all. Each
    holds a lease of :attr:`Limits.call_timeout`. A process that dies cannot
    hold a slot for longer, and a call that outlives its lease cannot continue
    beside the one that took its place.
"""

import enum
from collections.abc import Callable
from dataclasses import dataclass, replace

from lorexisvault.utilities.errors import KindError

from .model import (
    MAX_SELECTOR_MEMBERS,
    RETAG_CATEGORY,
    RETAG_TAGS,
    TIME_MAX,
    U32_MAX,
    Allow,
    Approval,
    ApprovalRequired,
    ApprovalState,
    Call,
    CallToken,
    Capability,
    Constraints,
    Decision,
    DeniedError,
    Deny,
    Grant,
    Identity,
    LimitError,
    Limits,
    ReasonCode,
    Request,
    add_time,
)
from .text import AgentId, ApprovalId, GrantId, InstanceId, OperationDigest

_ID_LIMIT = TIME_MAX
"""Identifier counters are stored as unsigned 64-bit integers."""


class AdminErrorKind(enum.Enum):
    UNKNOWN_IDENTITY = "unknown agent identity"
    IDENTITY_EXISTS = "agent identity already exists"
    """Identifiers are never reused, not even those of revoked identities."""
    IDENTITY_REVOKED = "agent identity is revoked"
    IDENTITY_NOT_CURRENT = "agent identity is expired or not yet valid"
    UNKNOWN_GRANT = "unknown grant"
    GRANT_REVOKED = "grant is revoked"
    EXPIRY_NOT_IN_FUTURE = "grant expiry must be in the future"
    LIFETIME_TOO_LONG = "grant lifetime exceeds the configured maximum"
    ZERO_MAX_USES = "grant maximum uses must be at least one"
    EMPTY_SELECTOR = "grant selectors and allowlists must not be empty"
    SELECTOR_TOO_LARGE = "a grant selector or allowlist has too many members"
    DESTINATIONS_REQUIRED = "credential.use grants need a destination allowlist"
    CONSTRAINT_NOT_APPLICABLE = "a grant constraint does not apply to its capability"
    RETAG_REQUIRES_APPROVAL = "update grants that change tags or category must require approval"
    UNKNOWN_APPROVAL = "unknown approval"
    DIGEST_MISMATCH = "the operation digest does not match the approval"
    APPROVAL_EXPIRED = "approval has expired"
    APPROVAL_NOT_PENDING = "approval was already answered"
    KILL_SWITCH_ENGAGED = "agent access is disabled"
    ID_SPACE_EXHAUSTED = "identifier space exhausted"


class AdminError(KindError[AdminErrorKind]):
    """An administrator operation was refused. Carries no request data."""


class RestoreErrorKind(enum.Enum):
    INVALID_LIMITS = "limits are invalid"
    INVALID_COUNTER = "an identifier counter is zero"
    DUPLICATE_IDENTITY = "duplicate identity"
    DUPLICATE_GRANT = "duplicate grant"
    GRANT_ID_OUT_OF_RANGE = "a grant identifier is out of range"
    UNKNOWN_IDENTITY = "a record names an unknown identity"
    UNKNOWN_GRANT = "an approval or call names an unknown grant"
    INVALID_CONSTRAINTS = "a grant's constraints are invalid"
    USES_ABOVE_MAX = "a grant has more uses than its maximum"
    DUPLICATE_APPROVAL = "duplicate approval"
    APPROVAL_ID_OUT_OF_RANGE = "an approval identifier is out of range"
    INVALID_APPROVAL = "an approval record is inconsistent"
    DUPLICATE_CALL = "duplicate call"
    CALL_ID_OUT_OF_RANGE = "a call sequence number is out of range"
    TIME_AFTER_CLOCK = "a recorded time is later than the clock"
    INVALID_RATE_LOG = "a rate log is inconsistent"


class RestoreError(KindError[RestoreErrorKind]):
    """Stored state is inconsistent. Carries no stored data."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PolicyState:
    """The complete storable state, ordered by identifier."""

    kill_switch: bool
    epoch: int
    """Saturating count of kill-switch engagements and clock resets."""
    clock: int
    next_grant: int
    """The next identifier to assign; every stored one is lower."""
    next_approval: int
    next_call: int
    identities: tuple[Identity, ...]
    grants: tuple[Grant, ...]
    approvals: tuple[Approval, ...]
    calls: tuple[Call, ...]
    rate_logs: tuple[tuple[AgentId, tuple[int, ...]], ...]


@dataclass(frozen=True, slots=True)
class _Use:
    """Plan: allow under this grant."""

    grant: GrantId


@dataclass(frozen=True, slots=True)
class _Ask:
    """Plan: record a new pending approval under this grant."""

    grant: GrantId


class Policy:
    """Identities, grants, approvals, the kill switch, and call accounting."""

    def __init__(self, limits: Limits, instance: InstanceId, *, kill_switch: bool) -> None:
        limits.validate()
        self.limits = limits
        self.instance = instance
        self._kill_switch = kill_switch
        self._epoch = 0
        self._clock = 0
        self._next_grant = self._next_approval = self._next_call = 1
        self._identities: dict[AgentId, Identity] = {}
        self._grants: dict[GrantId, Grant] = {}
        self._approvals: dict[ApprovalId, Approval] = {}
        self._calls: dict[int, Call] = {}
        self._rate_logs: dict[AgentId, list[int]] = {}

    def gate(self, agent: AgentId) -> "AgentGate":
        """The decision interface for one authenticated identity."""
        return AgentGate(self, agent)

    @property
    def kill_switch(self) -> bool:
        return self._kill_switch

    @property
    def clock(self) -> int:
        """The latest time the policy has seen."""
        return self._clock

    @property
    def identities(self) -> list[Identity]:
        return sorted(self._identities.values(), key=lambda identity: identity.id)

    @property
    def grants(self) -> list[Grant]:
        return sorted(self._grants.values(), key=lambda grant: grant.id)

    @property
    def approvals(self) -> list[Approval]:
        return sorted(self._approvals.values(), key=lambda approval: approval.id)

    def grant(self, grant: GrantId) -> Grant | None:
        return self._grants.get(grant)

    def approval(self, approval: ApprovalId) -> Approval | None:
        return self._approvals.get(approval)

    def in_flight(self, agent: AgentId) -> int:
        """The identity's calls, of every instance, whose lease has not ended."""
        return sum(c.agent == agent and self._clock < c.expires for c in self._calls.values())

    def _observe(self, now: int) -> int:
        """Advance the clock and return the effective time."""
        self._clock = max(self._clock, min(now, TIME_MAX))
        return self._clock

    # ----- Administrator surface -------------------------------------------

    def add_identity(self, identity: Identity) -> None:
        if identity.id in self._identities:
            raise AdminError(AdminErrorKind.IDENTITY_EXISTS)
        self._identities[identity.id] = identity

    def revoke_identity(self, agent: AgentId) -> None:
        """Revoke an identity and remove its approvals.

        The record stays, so that the identifier is never reused.
        """
        identity = self._identities.get(agent)
        if identity is None:
            raise AdminError(AdminErrorKind.UNKNOWN_IDENTITY)
        self._identities[agent] = replace(identity, revoked=True)
        self._keep_approvals(lambda approval: approval.agent != agent)

    def add_grant(
        self, agent: AgentId, capability: Capability, constraints: Constraints, now: int
    ) -> GrantId:
        """Validate and add a grant, created at the effective time."""
        now = self._observe(now)
        identity = self._identities.get(agent)
        if identity is None:
            raise AdminError(AdminErrorKind.UNKNOWN_IDENTITY)
        if identity.revoked:
            raise AdminError(AdminErrorKind.IDENTITY_REVOKED)
        if identity.validity(now):
            raise AdminError(AdminErrorKind.IDENTITY_NOT_CURRENT)
        if constraints.expires <= now:
            raise AdminError(AdminErrorKind.EXPIRY_NOT_IN_FUTURE)
        if constraints.expires - now > self.limits.max_grant_lifetime:
            raise AdminError(AdminErrorKind.LIFETIME_TOO_LONG)
        _validate_constraints(capability, constraints)
        if self._next_grant >= _ID_LIMIT:
            raise AdminError(AdminErrorKind.ID_SPACE_EXHAUSTED)
        grant = Grant(GrantId(self._next_grant), agent, capability, constraints, now)
        self._next_grant += 1
        self._grants[grant.id] = grant
        return grant.id

    def revoke_grant(self, grant: GrantId) -> None:
        """Revoke a grant and remove its approvals."""
        record = self._grants.get(grant)
        if record is None:
            raise AdminError(AdminErrorKind.UNKNOWN_GRANT)
        self._grants[grant] = replace(record, revoked=True)
        self._keep_approvals(lambda approval: approval.grant != grant)

    def remove_ended_grants(self, now: int) -> int:
        """Remove revoked and expired grants that no call or approval names.

        Returns how many. Nothing else removes a grant, and a removed one
        cannot come back through :meth:`reset_clock`, so confirm the clock
        first. Identifiers are not reused.
        """
        now = self._observe(now)
        self._prune(now)
        named = {call.grant for call in self._calls.values()}
        named |= {approval.grant for approval in self._approvals.values()}
        ended = [
            grant.id
            for grant in self._grants.values()
            if grant.id not in named and (grant.revoked or now >= grant.constraints.expires)
        ]
        for grant_id in ended:
            del self._grants[grant_id]
        return len(ended)

    def set_kill_switch(self, engaged: bool) -> None:
        """Turn agents off or on again.

        Turning them off deletes every approval and interrupts every call in
        progress, even if the switch is cleared before the call looks.
        """
        self._kill_switch = engaged
        if engaged:
            self._approvals.clear()
            self._interrupt_calls()

    def reset_clock(self, now: int) -> None:
        """Recover from a clock that ran ahead, after confirming the time.

        Deletes every approval and rate log, interrupts calls in progress, and
        bounds their leases. Grants and identities keep their times, so a grant
        that only seemed expired is valid again, and one added meanwhile is not
        yet valid. Review the grants afterwards.
        """
        self._clock = now
        self._approvals.clear()
        self._rate_logs.clear()
        self._interrupt_calls()
        latest = add_time(now, self.limits.call_timeout)
        for call in self._calls.values():
            self._calls[call.seq] = replace(call, expires=min(call.expires, latest))

    def _interrupt_calls(self) -> None:
        self._epoch = min(self._epoch + 1, TIME_MAX)
        for call in self._calls.values():
            self._calls[call.seq] = replace(call, interrupted=True)

    def approve(self, approval: ApprovalId, digest: OperationDigest, now: int) -> None:
        """Approve a pending approval.

        ``digest`` must be the one the surface showed with it, so that an
        identifier alone never approves anything.
        """
        now = self._observe(now)
        if self._kill_switch:
            raise AdminError(AdminErrorKind.KILL_SWITCH_ENGAGED)
        record = self._pending(approval, digest, now)
        identity, grant = self._identities.get(record.agent), self._grants.get(record.grant)
        if identity is None or identity.revoked:
            raise AdminError(AdminErrorKind.IDENTITY_REVOKED)
        if grant is None or grant.revoked:
            raise AdminError(AdminErrorKind.GRANT_REVOKED)
        self._approvals[approval] = replace(record, state=ApprovalState.APPROVED)

    def deny_approval(self, approval: ApprovalId, digest: OperationDigest, now: int) -> None:
        """Deny a pending approval. Identical requests then fail until it expires."""
        record = self._pending(approval, digest, self._observe(now))
        self._approvals[approval] = replace(record, state=ApprovalState.DENIED)

    def _pending(self, approval: ApprovalId, digest: OperationDigest, now: int) -> Approval:
        record = self._approvals.get(approval)
        if record is None:
            raise AdminError(AdminErrorKind.UNKNOWN_APPROVAL)
        if record.digest != digest:
            raise AdminError(AdminErrorKind.DIGEST_MISMATCH)
        if not record.is_live(now):
            raise AdminError(AdminErrorKind.APPROVAL_EXPIRED)
        if record.state is not ApprovalState.PENDING:
            raise AdminError(AdminErrorKind.APPROVAL_NOT_PENDING)
        return record

    def prune(self, now: int) -> None:
        """Drop expired approvals, ended calls, and old rate-log entries."""
        self._prune(self._observe(now))

    def _prune(self, now: int) -> None:
        self._keep_approvals(lambda approval: now < approval.expires)
        self._calls = {seq: call for seq, call in self._calls.items() if now < call.expires}
        logs = {agent: self._recent(agent, now) for agent in self._rate_logs}
        self._rate_logs = {agent: log for agent, log in logs.items() if log}

    def _keep_approvals(self, keep: Callable[[Approval], bool]) -> None:
        self._approvals = {a.id: a for a in self._approvals.values() if keep(a)}

    def _recent(self, agent: AgentId, now: int) -> list[int]:
        window = self.limits.rate_window
        return [time for time in self._rate_logs.get(agent, ()) if add_time(time, window) > now]

    # ----- Decisions, through AgentGate ------------------------------------

    def _decide(self, agent: AgentId, request: Request, now: int) -> Decision:
        now = self._observe(now)
        if reason := self._unavailable(agent, now):
            return Deny(reason)
        # Everything is evaluated before any state changes. From here every
        # outcome takes a rate slot, so probing is bounded.
        plan = self._evaluate(agent, request, now)
        self._prune(now)
        self._rate_logs.setdefault(agent, []).append(now)
        match plan:
            case _Use(grant):
                return self._use(agent, request, grant, now)
            case _Ask(grant):
                return self._ask(agent, request, grant, now)
            case _:
                return plan

    def _unavailable(self, agent: AgentId, now: int) -> ReasonCode | None:
        """Checks that take no rate slot and reveal nothing about grants."""
        if reason := self._identity_refusal(agent, now):
            return reason
        if self._kill_switch:
            return ReasonCode.KILL_SWITCH_ENGAGED
        if self.in_flight(agent) >= self.limits.max_concurrent_calls:
            return ReasonCode.CONCURRENCY_LIMIT
        if len(self._recent(agent, now)) >= self.limits.max_calls_per_window:
            return ReasonCode.RATE_LIMIT
        return None

    def _identity_refusal(self, agent: AgentId, now: int) -> ReasonCode | None:
        identity = self._identities.get(agent)
        return ReasonCode.UNKNOWN_IDENTITY if identity is None else identity.validity(now)

    def _evaluate(
        self, agent: AgentId, request: Request, now: int
    ) -> Deny | ApprovalRequired | _Use | _Ask:
        reasons: list[ReasonCode] = []
        needs_approval: list[GrantId] = []
        for grant in self.grants:
            if grant.agent != agent or grant.capability is not request.capability:
                continue
            if reason := grant.refusal(request, now):
                reasons.append(reason)
            elif grant.constraints.requires_approval:
                needs_approval.append(grant.id)
            else:
                return _Use(grant.id)
        if not needs_approval:
            # The grant that got furthest explains the denial best.
            return Deny(max(reasons, key=_progress, default=ReasonCode.NO_GRANT))
        context = request.approval
        if context is None:
            return Deny(ReasonCode.OPERATION_DIGEST_REQUIRED)

        live = [a for a in self.approvals if a.agent == agent and a.is_live(now)]
        same_digest = [a for a in live if a.digest == context.digest]
        if any(
            a.operation != request.operation or a.description != context.description
            for a in same_digest
        ):
            return Deny(ReasonCode.APPROVAL_MISMATCH)
        usable = [a for a in same_digest if a.grant in needs_approval]
        if any(a.state is ApprovalState.DENIED for a in usable):
            return Deny(ReasonCode.APPROVAL_DENIED)
        for approval in usable:
            if approval.state is ApprovalState.APPROVED:
                return _Use(approval.grant)
        if usable:
            return ApprovalRequired(usable[0].id, context.digest)
        if len(live) >= self.limits.max_pending_approvals:
            return Deny(ReasonCode.PENDING_APPROVAL_LIMIT)
        return _Ask(needs_approval[0])

    def _use(self, agent: AgentId, request: Request, grant_id: GrantId, now: int) -> Decision:
        grant = self._grants[grant_id]
        if self._next_call >= _ID_LIMIT or grant.uses >= U32_MAX:
            return Deny(ReasonCode.STATE_EXHAUSTED)
        self._grants[grant_id] = replace(grant, uses=grant.uses + 1)
        seq = self._next_call
        self._next_call += 1
        expires = add_time(now, self.limits.call_timeout)
        self._calls[seq] = Call(seq, self.instance, agent, grant_id, expires)
        if context := request.approval:
            # An allowed call ends every approval with its digest, so none is
            # left over for reuse.
            self._keep_approvals(lambda a: a.agent != agent or a.digest != context.digest)
        return Allow(grant_id, CallToken(self.instance, seq))

    def _ask(self, agent: AgentId, request: Request, grant: GrantId, now: int) -> Decision:
        context = request.approval
        if context is None or self._next_approval >= _ID_LIMIT:
            return Deny(ReasonCode.STATE_EXHAUSTED)
        approval = Approval(
            ApprovalId(self.instance, self._next_approval),
            agent,
            grant,
            context.digest,
            request.operation,
            context.description,
            requested=now,
            expires=add_time(now, self.limits.approval_ttl),
        )
        self._next_approval += 1
        self._approvals[approval.id] = approval
        return ApprovalRequired(approval.id, context.digest)

    def _finish_call(self, agent: AgentId, token: CallToken) -> None:
        call = self._calls.get(token.seq)
        if call and call.agent == agent and call.instance == token.instance == self.instance:
            del self._calls[token.seq]

    def _revalidate(self, agent: AgentId, token: CallToken, now: int) -> ReasonCode | None:
        now = self._observe(now)
        if token.instance != self.instance:
            return ReasonCode.CALL_UNKNOWN
        call = self._calls.get(token.seq)
        if call is None:
            # An issued call that is gone was finished or its lease ended.
            issued = token.seq < self._next_call
            return ReasonCode.CALL_EXPIRED if issued else ReasonCode.CALL_UNKNOWN
        if call.instance != token.instance or call.agent != agent:
            return ReasonCode.CALL_UNKNOWN
        if self._kill_switch:
            return ReasonCode.KILL_SWITCH_ENGAGED
        if call.interrupted:
            return ReasonCode.CALL_INTERRUPTED
        if now >= call.expires:
            return ReasonCode.CALL_EXPIRED
        if reason := self._identity_refusal(agent, now):
            return reason
        grant = self._grants.get(call.grant)
        if grant is None or grant.agent != agent:
            return ReasonCode.NO_GRANT
        return grant.validity(now)

    # ----- Stored state ----------------------------------------------------

    def export_state(self) -> PolicyState:
        """Everything except expired approvals and ended calls."""
        return PolicyState(
            kill_switch=self._kill_switch,
            epoch=self._epoch,
            clock=self._clock,
            next_grant=self._next_grant,
            next_approval=self._next_approval,
            next_call=self._next_call,
            identities=tuple(self.identities),
            grants=tuple(self.grants),
            approvals=tuple(a for a in self.approvals if self._clock < a.expires),
            calls=tuple(
                call for _, call in sorted(self._calls.items()) if self._clock < call.expires
            ),
            rate_logs=tuple((agent, tuple(log)) for agent, log in sorted(self._rate_logs.items())),
        )

    @classmethod
    def restore(cls, limits: Limits, instance: InstanceId, state: PolicyState) -> "Policy":
        """Rebuild a policy from stored state, after validating all of it.

        Use counts are never reset, and no lease lasts longer than one call
        timeout from the stored clock.
        """
        try:
            policy = cls(limits, instance, kill_switch=state.kill_switch)
        except LimitError:
            raise RestoreError(RestoreErrorKind.INVALID_LIMITS) from None
        _require(
            min(state.next_grant, state.next_approval, state.next_call) > 0,
            RestoreErrorKind.INVALID_COUNTER,
        )
        policy._epoch, policy._clock = state.epoch, state.clock
        policy._next_grant = state.next_grant
        policy._next_approval = state.next_approval
        policy._next_call = state.next_call
        for identity in state.identities:
            _require(identity.id not in policy._identities, RestoreErrorKind.DUPLICATE_IDENTITY)
            policy._identities[identity.id] = identity
        for grant in state.grants:
            policy._restore_grant(grant)
        for approval in state.approvals:
            policy._restore_approval(approval)
        for call in state.calls:
            policy._restore_call(call)
        for agent, log in state.rate_logs:
            policy._restore_rate_log(agent, log)
        policy._prune(state.clock)
        return policy

    def _restore_grant(self, grant: Grant) -> None:
        _require(0 < grant.id < self._next_grant, RestoreErrorKind.GRANT_ID_OUT_OF_RANGE)
        _require(grant.agent in self._identities, RestoreErrorKind.UNKNOWN_IDENTITY)
        try:
            _validate_constraints(grant.capability, grant.constraints)
        except AdminError:
            raise RestoreError(RestoreErrorKind.INVALID_CONSTRAINTS) from None
        _require(grant.constraints.expires > grant.created, RestoreErrorKind.INVALID_CONSTRAINTS)
        limit = grant.constraints.max_uses
        _require(limit is None or grant.uses <= limit, RestoreErrorKind.USES_ABOVE_MAX)
        _require(grant.id not in self._grants, RestoreErrorKind.DUPLICATE_GRANT)
        self._grants[grant.id] = grant

    def _restore_approval(self, approval: Approval) -> None:
        seq = approval.id.seq
        _require(0 < seq < self._next_approval, RestoreErrorKind.APPROVAL_ID_OUT_OF_RANGE)
        _require(
            all(seq != other.seq for other in self._approvals), RestoreErrorKind.DUPLICATE_APPROVAL
        )
        grant = self._owned_grant(approval)
        operation = approval.operation
        _require(
            operation.capability is grant.capability
            and operation.approval is None
            and approval.expires > approval.requested,
            RestoreErrorKind.INVALID_APPROVAL,
        )
        _require(approval.requested <= self._clock, RestoreErrorKind.TIME_AFTER_CLOCK)
        self._approvals[approval.id] = approval

    def _restore_call(self, call: Call) -> None:
        _require(0 < call.seq < self._next_call, RestoreErrorKind.CALL_ID_OUT_OF_RANGE)
        self._owned_grant(call)
        _require(call.seq not in self._calls, RestoreErrorKind.DUPLICATE_CALL)
        latest = add_time(self._clock, self.limits.call_timeout)
        self._calls[call.seq] = replace(call, expires=min(call.expires, latest))

    def _restore_rate_log(self, agent: AgentId, log: tuple[int, ...]) -> None:
        _require(agent in self._identities, RestoreErrorKind.UNKNOWN_IDENTITY)
        _require(all(time <= self._clock for time in log), RestoreErrorKind.TIME_AFTER_CLOCK)
        _require(agent not in self._rate_logs, RestoreErrorKind.INVALID_RATE_LOG)
        # A tighter limit than when the log was written keeps the newest
        # entries, which is at least as restrictive.
        self._rate_logs[agent] = sorted(log)[-self.limits.max_calls_per_window :]

    def _owned_grant(self, record: Approval | Call) -> Grant:
        _require(record.agent in self._identities, RestoreErrorKind.UNKNOWN_IDENTITY)
        grant = self._grants.get(record.grant)
        if grant is None or grant.agent != record.agent:
            raise RestoreError(RestoreErrorKind.UNKNOWN_GRANT)
        return grant


class AgentGate:
    """All a server needs per call, for the identity it authenticated.

    It offers no way to change grants, approvals, identities, or the kill
    switch.
    """

    def __init__(self, policy: Policy, agent: AgentId) -> None:
        self._policy = policy
        self.agent = agent

    def grant(self, grant: GrantId) -> Grant | None:
        """One of this identity's grants, for filtering results under it."""
        record = self._policy.grant(grant)
        return record if record and record.agent == self.agent else None

    def decide(self, request: Request, now: int) -> Decision:
        """Decide one request.

        Checks in order that the identity is current, the kill switch is off,
        the concurrency and rate limits are not reached, and one grant covers
        the request. If only grants that require approval do, an approval must
        exist for the exact operation, digest, and description.

        The lowest-numbered grant without an approval requirement is
        preferred, then one that holds an approval, then the lowest-numbered.
        """
        return self._policy._decide(self.agent, request, now)

    def revalidate(self, call: CallToken, now: int) -> None:
        """Raise :class:`DeniedError` if a call in progress must stop.

        Check between steps. The use count is not checked, because the call
        itself may have taken the last use.
        """
        if reason := self._policy._revalidate(self.agent, call, now):
            raise DeniedError(reason)

    def finish_call(self, call: CallToken) -> None:
        """Release an allowed call's slot, whatever the operation's outcome."""
        self._policy._finish_call(self.agent, call)


_EARLY = (
    ReasonCode.GRANT_REVOKED,
    ReasonCode.GRANT_NOT_YET_VALID,
    ReasonCode.GRANT_EXPIRED,
    ReasonCode.USES_EXHAUSTED,
)


def _progress(reason: ReasonCode) -> int:
    """How far a grant got before failing."""
    return _EARLY.index(reason) if reason in _EARLY else len(_EARLY)


def _require(condition: bool, kind: RestoreErrorKind) -> None:
    if not condition:
        raise RestoreError(kind)


def _validate_constraints(capability: Capability, constraints: Constraints) -> None:
    """Check what does not depend on time, for new and restored grants."""
    c = constraints
    if c.max_uses is not None and not 0 < c.max_uses <= U32_MAX:
        raise AdminError(AdminErrorKind.ZERO_MAX_USES)
    selectors = (c.entries, c.tags, c.categories, c.destinations)
    if any(selector is not None and not selector for selector in selectors):
        raise AdminError(AdminErrorKind.EMPTY_SELECTOR)
    if any(len(members or ()) > MAX_SELECTOR_MEMBERS for members in (*selectors, c.parameters)):
        raise AdminError(AdminErrorKind.SELECTOR_TOO_LARGE)
    uses_destinations = capability is Capability.CREDENTIAL_USE
    if uses_destinations and c.destinations is None:
        raise AdminError(AdminErrorKind.DESTINATIONS_REQUIRED)
    if (
        (c.destinations is not None and not uses_destinations)
        or (c.has_entry_selectors and capability is Capability.VAULT_STATUS)
        or (c.fields and not capability.returns_entry_fields)
    ):
        raise AdminError(AdminErrorKind.CONSTRAINT_NOT_APPLICABLE)
    names_retag = not {RETAG_TAGS, RETAG_CATEGORY}.isdisjoint(c.parameters or ())
    if capability is Capability.ENTRIES_UPDATE and names_retag and not c.requires_approval:
        raise AdminError(AdminErrorKind.RETAG_REQUIRES_APPROVAL)
