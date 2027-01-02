"""Capabilities, requests, grants, and the other records of the engine.

Every record is immutable. Times are milliseconds since the Unix epoch. A
record with an expiry is expired when ``now >= expires``.
"""

import enum
from dataclasses import dataclass, field, replace

from lorexisvault.utilities.errors import KindError

from .destination import Destination
from .text import (
    AgentId,
    ApprovalId,
    Category,
    DisplayName,
    EntryRef,
    GrantId,
    InstanceId,
    OperationDescription,
    OperationDigest,
    ParameterName,
    Tag,
)

TIME_MAX = (1 << 64) - 1
"""The latest representable time."""
U32_MAX = (1 << 32) - 1
MAX_SELECTOR_MEMBERS = 256
"""Most members one selector, allowlist, or parameter set of a grant may have."""
MAX_REQUEST_SET_MEMBERS = 64
"""Most tags of one entry, and most parameter names, in a request. Requests are
stored with pending approvals."""
RETAG_TAGS = ParameterName("tags")
RETAG_CATEGORY = ParameterName("category")


def add_time(time: int, duration: int) -> int:
    """Add a duration, ending at :data:`TIME_MAX`."""
    return min(time + duration, TIME_MAX)


class Capability(enum.Enum):
    """One operation an agent may be granted."""

    ENTRIES_LIST = "entries.list"
    ENTRIES_SEARCH = "entries.search"
    ENTRIES_INSPECT = "entries.inspect"
    """Read one entry's non-secret fields."""
    ENTRIES_CREATE = "entries.create"
    ENTRIES_UPDATE = "entries.update"
    ENTRIES_TRASH = "entries.trash"
    GENERATE_PASSWORD = "generate.password"
    """Generate a password into an entry. It is stored, never returned."""
    CREDENTIAL_USE = "credential.use"
    """A server-side operation that uses a credential for an allowed
    destination. A grant allows every selected entry at every listed
    destination; use one grant per pairing to keep credentials apart."""
    VAULT_STATUS = "vault.status"
    """Lock state and counts."""

    @property
    def requires_entry(self) -> bool:
        """Whether every request must name one existing entry."""
        return self in _SINGLE_ENTRY

    @property
    def returns_entry_fields(self) -> bool:
        """Whether a grant may name extra fields that results include."""
        return self in _RETURNS_FIELDS

    @property
    def returns_many_entries(self) -> bool:
        """Whether a request may promise to filter its results."""
        return self in _RETURNS_MANY


_SINGLE_ENTRY = {
    Capability.ENTRIES_INSPECT,
    Capability.ENTRIES_UPDATE,
    Capability.ENTRIES_TRASH,
    Capability.CREDENTIAL_USE,
}
_RETURNS_MANY = {Capability.ENTRIES_LIST, Capability.ENTRIES_SEARCH}
_RETURNS_FIELDS = _RETURNS_MANY | {Capability.ENTRIES_INSPECT}


class EntryField(enum.Enum):
    """A non-secret field that results may include beyond handle and title.

    The set is closed: passwords, notes, hidden custom fields, usernames, and
    password history can never be named.
    """

    CATEGORY = "category"
    TAGS = "tags"
    HOST = "host"
    """The normalized host of the entry's URL, without path or query."""
    CREATED = "created"
    MODIFIED = "modified"


class ReasonCode(enum.Enum):
    """A fixed reason for a denial or a limit failure.

    The value is for the audit log and the administrator only. It tells which
    constraint failed, so returning it to an agent would let the agent map its
    grants. Agents receive only :attr:`mcp_error_code`.
    """

    KILL_SWITCH_ENGAGED = "kill_switch_engaged"
    UNKNOWN_IDENTITY = "unknown_identity"
    IDENTITY_REVOKED = "identity_revoked"
    IDENTITY_NOT_YET_VALID = "identity_not_yet_valid"
    IDENTITY_EXPIRED = "identity_expired"
    NO_GRANT = "no_grant"
    GRANT_REVOKED = "grant_revoked"
    GRANT_NOT_YET_VALID = "grant_not_yet_valid"
    GRANT_EXPIRED = "grant_expired"
    USES_EXHAUSTED = "uses_exhausted"
    ENTRY_REQUIRED = "entry_required"
    """The request lacks entry facts, or the promise to filter results."""
    ENTRY_NOT_ALLOWED = "entry_not_allowed"
    TAG_NOT_ALLOWED = "tag_not_allowed"
    CATEGORY_NOT_ALLOWED = "category_not_allowed"
    DESTINATION_REQUIRED = "destination_required"
    DESTINATION_NOT_ALLOWED = "destination_not_allowed"
    PARAMETER_NOT_ALLOWED = "parameter_not_allowed"
    FIELD_NOT_ALLOWED = "field_not_allowed"
    CONCURRENCY_LIMIT = "concurrency_limit"
    RATE_LIMIT = "rate_limit"
    PENDING_APPROVAL_LIMIT = "pending_approval_limit"
    OPERATION_DIGEST_REQUIRED = "operation_digest_required"
    """The grant requires approval and the request has no approval context."""
    APPROVAL_DENIED = "approval_denied"
    INVALID_REQUEST = "invalid_request"
    """The request is malformed for its capability."""
    RESULTING_ENTRY_REQUIRED = "resulting_entry_required"
    RESULTING_ENTRY_MISMATCH = "resulting_entry_mismatch"
    RETAG_NOT_ALLOWED = "retag_not_allowed"
    """An update touches tags or category without a grant that names that
    parameter and requires approval."""
    SEARCH_FIELD_NOT_ALLOWED = "search_field_not_allowed"
    APPROVAL_MISMATCH = "approval_mismatch"
    """An approval exists for this digest but for a different operation."""
    CALL_UNKNOWN = "call_unknown"
    CALL_INTERRUPTED = "call_interrupted"
    """The kill switch was set after the call began."""
    STATE_EXHAUSTED = "state_exhausted"
    """The engine has run out of identifiers."""
    CALL_EXPIRED = "call_expired"
    RESULT_TOO_MANY_ITEMS = "result_too_many_items"
    RESULT_TOO_LARGE = "result_too_large"

    @property
    def mcp_error_code(self) -> str:
        """The only code the server returns to an agent."""
        return "limit_exceeded" if self in _LIMIT_REASONS else "denied"


_LIMIT_REASONS = {
    ReasonCode.CONCURRENCY_LIMIT,
    ReasonCode.RATE_LIMIT,
    ReasonCode.PENDING_APPROVAL_LIMIT,
    ReasonCode.CALL_EXPIRED,
    ReasonCode.RESULT_TOO_MANY_ITEMS,
    ReasonCode.RESULT_TOO_LARGE,
}


class DeniedError(KindError[ReasonCode]):
    """A call must stop, or its result must not be sent."""

    def __str__(self) -> str:
        return self.kind.mcp_error_code


class LimitErrorKind(enum.Enum):
    ZERO_LIMIT = "limits must be non-zero"
    DURATION_TOO_SHORT = "durations must be at least one millisecond"
    OUT_OF_RANGE = "a limit is too large"


class LimitError(KindError[LimitErrorKind]):
    """A :class:`Limits` value is unusable."""


@dataclass(frozen=True, slots=True, kw_only=True)
class Limits:
    """Per-identity limits. Durations are in milliseconds.

    The rate limit is a sliding log over ``(now - rate_window, now]``. Every
    request that passes the identity, kill-switch, concurrency, and rate checks
    is recorded, whatever its outcome, so an agent cannot probe its grants
    faster than the limit.
    """

    max_concurrent_calls: int = 4
    max_calls_per_window: int = 60
    rate_window: int = 60_000
    call_timeout: int = 10_000
    """The server stops a call that reaches it, and the call's lease ends."""
    max_result_items: int = 100
    max_result_bytes: int = 64 * 1024
    approval_ttl: int = 5 * 60_000
    """How long an approval stays valid, counted from the request."""
    max_grant_lifetime: int = 24 * 60 * 60_000
    max_pending_approvals: int = 16
    """Most unexpired approval records, answered or not. Bounds how many
    requests an agent can put in front of the user."""

    def validate(self) -> None:
        counts = (self.max_concurrent_calls, self.max_calls_per_window, self.max_pending_approvals)
        sizes = (self.max_result_items, self.max_result_bytes)
        durations = (
            self.rate_window,
            self.call_timeout,
            self.approval_ttl,
            self.max_grant_lifetime,
        )
        if min(counts + sizes) < 1:
            raise LimitError(LimitErrorKind.ZERO_LIMIT)
        if min(durations) < 1:
            raise LimitError(LimitErrorKind.DURATION_TOO_SHORT)
        if max(counts) > U32_MAX or max(sizes + durations) > TIME_MAX:
            raise LimitError(LimitErrorKind.OUT_OF_RANGE)

    def check_result(self, items: int, size: int) -> None:
        """Check a finished result before it is sent. The caps are inclusive."""
        if items > self.max_result_items:
            raise DeniedError(ReasonCode.RESULT_TOO_MANY_ITEMS)
        if size > self.max_result_bytes:
            raise DeniedError(ReasonCode.RESULT_TOO_LARGE)


@dataclass(frozen=True, slots=True)
class EntryFacts:
    """Facts about one entry, read from the vault and never from arguments."""

    reference: EntryRef | None
    """Absent for an entry that does not exist yet."""
    tags: frozenset[Tag] = frozenset()
    category: Category | None = None


@dataclass(frozen=True, slots=True)
class ApprovalContext:
    """The digest of an exact operation and the description the user sees.

    The digest must cover everything that makes the operation what it is, so
    that approving one operation never approves another.
    """

    digest: OperationDigest = field(repr=False)
    description: OperationDescription


@dataclass(frozen=True, slots=True)
class Request:
    """One call to be authorized.

    The server builds it after authenticating its identity and validating all
    input. Everything except the approval context is the *operation*, which an
    approval is bound to as well as to its digest.
    """

    capability: Capability
    entry: EntryFacts | None = None
    """The entry as stored or, for a create, as it will be created."""
    resulting: EntryFacts | None = None
    """For an update, the entry as it would be after the change."""
    result_filter: bool = False
    """The server's promise to pass every result of this list or search
    through :meth:`Grant.covers_entry`. The engine cannot see the results, so
    a grant with entry selectors needs it."""
    destination: Destination | None = None
    parameters: frozenset[ParameterName] = field(default=frozenset(), repr=False)
    """The names of the parameters the call supplies."""
    fields: frozenset[EntryField] = frozenset()
    """The extra fields the call asks to receive."""
    searched: frozenset[EntryField] = frozenset()
    """The fields a search matches besides the title. A grant must allow them,
    so that a search cannot reveal a field the agent may not read."""
    approval: ApprovalContext | None = None

    @property
    def operation(self) -> "Request":
        """This request without its approval context."""
        return replace(self, approval=None)


@dataclass(frozen=True, slots=True, kw_only=True)
class Constraints:
    """What narrows one grant.

    Constraints on what leaves the vault, ``destinations`` and ``fields``,
    default to nothing. The others default to everything the capability allows.
    A selector or allowlist that is present must not be empty, because that
    would be ambiguous; an empty parameter set means no parameters.

    Any member of one selector suffices. Every selector that is set must match.
    Constraints of different grants are never combined.
    """

    expires: int
    entries: frozenset[EntryRef] | None = None
    tags: frozenset[Tag] | None = None
    categories: frozenset[Category] | None = None
    destinations: frozenset[Destination] | None = None
    parameters: frozenset[ParameterName] | None = field(default=None, repr=False)
    """An update may change tags or category only under a grant that names the
    parameter here and requires approval."""
    fields: frozenset[EntryField] = frozenset()
    max_uses: int | None = None
    requires_approval: bool = False

    @property
    def has_entry_selectors(self) -> bool:
        return any(s is not None for s in (self.entries, self.tags, self.categories))


@dataclass(frozen=True, slots=True)
class Grant:
    """One capability given to one identity."""

    id: GrantId
    agent: AgentId
    capability: Capability
    constraints: Constraints
    created: int
    uses: int = 0
    """How many allowed decisions it has given."""
    revoked: bool = False

    @property
    def uses_remaining(self) -> int | None:
        limit = self.constraints.max_uses
        return None if limit is None else max(limit - self.uses, 0)

    def covers_entry(self, facts: EntryFacts) -> bool:
        """Whether the entry selectors admit this entry. The server filters
        list and search results with it."""
        return self._entry_mismatch(facts) is None

    def validity(self, now: int) -> ReasonCode | None:
        """Why the grant is not current at ``now``, leaving aside its uses."""
        if self.revoked:
            return ReasonCode.GRANT_REVOKED
        if now < self.created:
            return ReasonCode.GRANT_NOT_YET_VALID
        if now >= self.constraints.expires:
            return ReasonCode.GRANT_EXPIRED
        return None

    def refusal(self, request: Request, now: int) -> ReasonCode | None:
        """Why this grant does not allow the request, if it does not."""
        if reason := self.validity(now):
            return reason
        if self.uses_remaining == 0:
            return ReasonCode.USES_EXHAUSTED
        return (
            _malformed(request)
            or self._entry_refusal(request)
            or (
                self._update_refusal(request)
                if request.capability is Capability.ENTRIES_UPDATE
                else None
            )
            or self._parameter_refusal(request)
        )

    def _entry_refusal(self, request: Request) -> ReasonCode | None:
        capability, facts = request.capability, request.entry
        selective = self.constraints.has_entry_selectors
        # The engine never sees the results, so the promise is needed whatever
        # else the request names.
        if capability.returns_many_entries and selective and not request.result_filter:
            return ReasonCode.ENTRY_REQUIRED
        if facts is None:
            filtered = capability.returns_many_entries and request.result_filter
            if capability.requires_entry or (selective and not filtered):
                return ReasonCode.ENTRY_REQUIRED
            return None
        if capability.requires_entry and facts.reference is None:
            return ReasonCode.ENTRY_REQUIRED
        return self._entry_mismatch(facts)

    def _entry_mismatch(self, facts: EntryFacts) -> ReasonCode | None:
        allowed = self.constraints
        if allowed.entries is not None and facts.reference not in allowed.entries:
            return ReasonCode.ENTRY_NOT_ALLOWED
        if allowed.tags is not None and allowed.tags.isdisjoint(facts.tags):
            return ReasonCode.TAG_NOT_ALLOWED
        if allowed.categories is not None and facts.category not in allowed.categories:
            return ReasonCode.CATEGORY_NOT_ALLOWED
        return None

    def _update_refusal(self, request: Request) -> ReasonCode | None:
        """The resulting facts must name the same entry and be covered too.
        Otherwise an agent could move an entry into another grant's scope."""
        stored, resulting = request.entry, request.resulting
        if resulting is None:
            return ReasonCode.RESULTING_ENTRY_REQUIRED
        if stored is None:
            return ReasonCode.ENTRY_REQUIRED
        if resulting.reference != stored.reference or not self.covers_entry(resulting):
            return ReasonCode.RESULTING_ENTRY_MISMATCH
        for name, changed in (
            (RETAG_TAGS, stored.tags != resulting.tags),
            (RETAG_CATEGORY, stored.category != resulting.category),
        ):
            requested = name in request.parameters
            granted = self.constraints.requires_approval and name in (
                self.constraints.parameters or ()
            )
            if (changed or requested) and not (requested and granted):
                return ReasonCode.RETAG_NOT_ALLOWED
        return None

    def _parameter_refusal(self, request: Request) -> ReasonCode | None:
        allowed = self.constraints
        if request.destination is None:
            if request.capability is Capability.CREDENTIAL_USE:
                return ReasonCode.DESTINATION_REQUIRED
        elif request.destination not in (allowed.destinations or ()):
            return ReasonCode.DESTINATION_NOT_ALLOWED
        if allowed.parameters is not None and not request.parameters <= allowed.parameters:
            return ReasonCode.PARAMETER_NOT_ALLOWED
        if not request.fields <= allowed.fields:
            return ReasonCode.FIELD_NOT_ALLOWED
        if not request.searched <= allowed.fields:
            return ReasonCode.SEARCH_FIELD_NOT_ALLOWED
        return None


def _malformed(request: Request) -> ReasonCode | None:
    """Rules that hold whatever the grant."""
    capability, entry = request.capability, request.entry
    sizes = [len(facts.tags) for facts in (entry, request.resulting) if facts]
    if (
        max([*sizes, len(request.parameters)]) > MAX_REQUEST_SET_MEMBERS
        or (request.resulting and capability is not Capability.ENTRIES_UPDATE)
        or (request.searched and capability is not Capability.ENTRIES_SEARCH)
        or (capability is Capability.ENTRIES_CREATE and entry and entry.reference)
    ):
        return ReasonCode.INVALID_REQUEST
    return None


class IdentityErrorKind(enum.Enum):
    EXPIRY_NOT_AFTER_CREATION = "identity expiry must be after its creation time"


class IdentityError(KindError[IdentityErrorKind]):
    """An identity record was rejected."""


@dataclass(frozen=True, slots=True)
class Identity:
    """An agent identity, created by the user.

    The token that authenticates a process as this identity is deliberately
    not part of it: checking it is the server's task.
    """

    id: AgentId
    display_name: DisplayName
    created: int
    expires: int | None = None
    revoked: bool = False

    def __post_init__(self) -> None:
        if self.expires is not None and self.expires <= self.created:
            raise IdentityError(IdentityErrorKind.EXPIRY_NOT_AFTER_CREATION)

    def validity(self, now: int) -> ReasonCode | None:
        """Why the identity is not current at ``now``, if it is not."""
        if self.revoked:
            return ReasonCode.IDENTITY_REVOKED
        if now < self.created:
            return ReasonCode.IDENTITY_NOT_YET_VALID
        if self.expires is not None and now >= self.expires:
            return ReasonCode.IDENTITY_EXPIRED
        return None


class ApprovalState(enum.Enum):
    PENDING = 0
    APPROVED = 1
    """The next identical request consumes it."""
    DENIED = 2
    """Identical requests are denied until it expires."""


@dataclass(frozen=True, slots=True)
class Approval:
    """A request for the user's approval of one operation.

    It is removed when consumed, when any allowed call of the identity has the
    same digest, when its identity or grant is revoked, and when the kill
    switch is set. Approving does not extend its expiry.
    """

    id: ApprovalId
    agent: AgentId
    grant: GrantId
    digest: OperationDigest = field(repr=False)
    operation: Request
    description: OperationDescription
    requested: int
    expires: int
    state: ApprovalState = ApprovalState.PENDING

    def is_live(self, now: int) -> bool:
        return self.requested <= now < self.expires


@dataclass(frozen=True, slots=True)
class Call:
    """One allowed call in progress, of any instance sharing the state."""

    seq: int
    instance: InstanceId
    agent: AgentId
    grant: GrantId
    expires: int
    """When its lease ends."""
    interrupted: bool = False


@dataclass(frozen=True, slots=True)
class CallToken:
    """Names one allowed call. Finish it once, whatever the call's outcome.

    A call that is never finished keeps its concurrency slot until its lease
    ends. A token from another policy instance matches nothing.
    """

    instance: InstanceId
    seq: int


@dataclass(frozen=True, slots=True)
class Allow:
    """The operation may run. Its use is counted and ``call`` holds a slot."""

    grant: GrantId
    call: CallToken


@dataclass(frozen=True, slots=True)
class Deny:
    """The operation must not run."""

    reason: ReasonCode


@dataclass(frozen=True, slots=True)
class ApprovalRequired:
    """The user must approve first. A later identical request then passes."""

    approval: ApprovalId
    digest: OperationDigest = field(repr=False)


type Decision = Allow | Deny | ApprovalRequired
