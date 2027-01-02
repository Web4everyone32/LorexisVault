"""The versioned plaintext encoding of limits and policy state.

Everything is a positional CBOR array of fixed length, so there are no names
to ignore. Decoding rebuilds each value through its validating constructor and
then requires the input to equal its own re-encoding, which rejects duplicate
or misordered set members. Records must be in strictly ascending order.
"""

from collections.abc import Callable, Iterable
from typing import Any

from lorexisvault.utilities.errors import KindError
from lorexisvault.utilities.text import decode_utf8
from lorexisvault.vault_format import FormatError, FormatErrorKind, cbor

from .destination import Destination
from .model import (
    TIME_MAX,
    U32_MAX,
    Approval,
    ApprovalState,
    Call,
    Capability,
    Constraints,
    EntryFacts,
    EntryField,
    Grant,
    Identity,
    Limits,
    Request,
)
from .policy import PolicyState
from .text import (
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

STATE_VERSION = 1
_FALSE, _TRUE, _NULL = b"\xf4", b"\xf5", b"\xf6"

_uint, _bytes, _text, _array = cbor.unsigned, cbor.byte_string, cbor.text, cbor.array


# ----- Encoding ------------------------------------------------------------


def encode(limits: Limits, state: PolicyState) -> bytes:
    return _array(_uint(STATE_VERSION), _encode_limits(limits), _encode_state(state))


def _bool(value: bool) -> bytes:
    return _TRUE if value else _FALSE


def _optional[T](value: T | None, encode_value: Callable[[T], bytes]) -> bytes:
    return _NULL if value is None else encode_value(value)


def _list[T](items: Iterable[T], encode_item: Callable[[T], bytes]) -> bytes:
    return _array(*map(encode_item, items))


def _labels(values: Iterable[EntryRef | Tag | Category | ParameterName]) -> bytes:
    return _list(sorted(value.value for value in values), _text)


def _origins(values: Iterable[Destination]) -> bytes:
    order = ("https", "http")
    ranked = sorted(values, key=lambda d: (order.index(d.scheme), d.host, d.port))
    return _list(ranked, lambda destination: _text(destination.origin))


_FIELD_ORDER = tuple(EntryField)


def _fields(values: Iterable[EntryField]) -> bytes:
    return _list(sorted(values, key=_FIELD_ORDER.index), lambda field: _text(field.value))


def _encode_limits(limits: Limits) -> bytes:
    return _array(
        *map(
            _uint,
            (
                limits.max_concurrent_calls,
                limits.max_calls_per_window,
                limits.rate_window,
                limits.call_timeout,
                limits.max_result_items,
                limits.max_result_bytes,
                limits.approval_ttl,
                limits.max_grant_lifetime,
                limits.max_pending_approvals,
            ),
        )
    )


def _encode_state(state: PolicyState) -> bytes:
    return _array(
        _bool(state.kill_switch),
        _uint(state.epoch),
        _uint(state.clock),
        _uint(state.next_grant),
        _uint(state.next_approval),
        _uint(state.next_call),
        _list(state.identities, _encode_identity),
        _list(state.grants, _encode_grant),
        _list(state.approvals, _encode_approval),
        _list(state.calls, _encode_call),
        _list(state.rate_logs, lambda log: _array(_bytes(log[0]), _list(log[1], _uint))),
    )


def _encode_identity(identity: Identity) -> bytes:
    return _array(
        _bytes(identity.id),
        _text(identity.display_name.value),
        _uint(identity.created),
        _optional(identity.expires, _uint),
        _bool(identity.revoked),
    )


def _encode_grant(grant: Grant) -> bytes:
    return _array(
        _uint(grant.id),
        _bytes(grant.agent),
        _text(grant.capability.value),
        _encode_constraints(grant.constraints),
        _uint(grant.created),
        _uint(grant.uses),
        _bool(grant.revoked),
    )


def _encode_constraints(constraints: Constraints) -> bytes:
    return _array(
        _uint(constraints.expires),
        _optional(constraints.entries, _labels),
        _optional(constraints.tags, _labels),
        _optional(constraints.categories, _labels),
        _optional(constraints.destinations, _origins),
        _optional(constraints.parameters, _labels),
        _fields(constraints.fields),
        _optional(constraints.max_uses, _uint),
        _bool(constraints.requires_approval),
    )


def _encode_facts(facts: EntryFacts) -> bytes:
    return _array(
        _optional(facts.reference, lambda reference: _text(reference.value)),
        _labels(facts.tags),
        _optional(facts.category, lambda category: _text(category.value)),
    )


def _encode_request(request: Request) -> bytes:
    """The operation, without an approval context: the engine stores none."""
    return _array(
        _text(request.capability.value),
        _optional(request.entry, _encode_facts),
        _optional(request.resulting, _encode_facts),
        _bool(request.result_filter),
        _optional(request.destination, lambda destination: _text(destination.origin)),
        _labels(request.parameters),
        _fields(request.fields),
        _fields(request.searched),
    )


def _encode_approval(approval: Approval) -> bytes:
    return _array(
        _bytes(approval.id.instance),
        _uint(approval.id.seq),
        _bytes(approval.agent),
        _uint(approval.grant),
        _bytes(approval.digest),
        _encode_request(approval.operation),
        _text(approval.description.value),
        _uint(approval.requested),
        _uint(approval.expires),
        _uint(approval.state.value),
    )


def _encode_call(call: Call) -> bytes:
    return _array(
        _uint(call.seq),
        _bytes(call.instance),
        _bytes(call.agent),
        _uint(call.grant),
        _uint(call.expires),
        _bool(call.interrupted),
    )


# ----- Decoding ------------------------------------------------------------


def decode(data: bytes) -> tuple[Limits, PolicyState]:
    """Decode authenticated plaintext, whose size the caller has bounded.

    Raises :class:`FormatError` with ``UNSUPPORTED_VERSION`` for another
    version, which is reported before the rest is judged, or ``MALFORMED``.
    """
    try:
        reader = _Reader(data)
        size = reader.head(cbor.MAJOR_ARRAY)
        if reader.uint() != STATE_VERSION:
            raise FormatError(FormatErrorKind.UNSUPPORTED_VERSION)
        reader.require(size == 3)
        limits, state = reader.limits(), reader.state()
        reader.require(reader.offset == len(data))
    except FormatError as error:
        if error.kind is FormatErrorKind.UNSUPPORTED_VERSION:
            raise
        raise FormatError(FormatErrorKind.MALFORMED) from None
    except (KindError, ValueError):
        raise FormatError(FormatErrorKind.MALFORMED) from None
    ordered = (
        _ascending([record.id for record in state.identities])
        and _ascending([record.id for record in state.grants])
        and _ascending([(record.id.instance, record.id.seq) for record in state.approvals])
        and _ascending([record.seq for record in state.calls])
        and _ascending([agent for agent, _ in state.rate_logs])
    )
    if not ordered or encode(limits, state) != data:
        raise FormatError(FormatErrorKind.MALFORMED)
    return limits, state


def _ascending(values: list[Any]) -> bool:
    return values == sorted(set(values))


class _Reader:
    """Reads the fixed layout in place, without building a value tree."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self.offset = 0

    def require(self, condition: bool) -> None:
        if not condition:
            raise FormatError(FormatErrorKind.MALFORMED)

    def head(self, major: int) -> int:
        head = cbor.read_head(self._data, self.offset)
        self.require(head.major == major)
        self.offset += head.length
        return head.value

    def array(self, size: int) -> None:
        self.require(self.head(cbor.MAJOR_ARRAY) == size)

    def many[T](self, read: Callable[[], T]) -> list[T]:
        # Every item takes at least one byte, so a false count ends early.
        return [read() for _ in range(self.head(cbor.MAJOR_ARRAY))]

    def maybe[T](self, read: Callable[[], T]) -> T | None:
        if self._data[self.offset : self.offset + 1] == _NULL:
            self.offset += 1
            return None
        return read()

    def uint(self, maximum: int = TIME_MAX) -> int:
        value = self.head(cbor.MAJOR_UNSIGNED)
        self.require(value <= maximum)
        return value

    def u32(self) -> int:
        return self.uint(U32_MAX)

    def boolean(self) -> bool:
        byte = self._data[self.offset : self.offset + 1]
        self.require(byte in (_FALSE, _TRUE))
        self.offset += 1
        return byte == _TRUE

    def _string(self, major: int) -> bytes:
        size = self.head(major)
        value = self._data[self.offset : self.offset + size]
        self.require(len(value) == size)
        self.offset += size
        return value

    def bytes(self) -> bytes:
        return self._string(cbor.MAJOR_BYTES)

    def text(self) -> str:
        value = decode_utf8(self._string(cbor.MAJOR_TEXT))
        if value is None:
            raise FormatError(FormatErrorKind.MALFORMED)
        return value

    def set[T](self, parse: Callable[[str], T]) -> frozenset[T]:
        return frozenset(self.many(lambda: parse(self.text())))

    def limits(self) -> Limits:
        self.array(9)
        return Limits(
            max_concurrent_calls=self.u32(),
            max_calls_per_window=self.u32(),
            rate_window=self.uint(),
            call_timeout=self.uint(),
            max_result_items=self.uint(),
            max_result_bytes=self.uint(),
            approval_ttl=self.uint(),
            max_grant_lifetime=self.uint(),
            max_pending_approvals=self.u32(),
        )

    def state(self) -> PolicyState:
        self.array(11)
        return PolicyState(
            kill_switch=self.boolean(),
            epoch=self.uint(),
            clock=self.uint(),
            next_grant=self.uint(),
            next_approval=self.uint(),
            next_call=self.uint(),
            identities=tuple(self.many(self.identity)),
            grants=tuple(self.many(self.grant)),
            approvals=tuple(self.many(self.approval)),
            calls=tuple(self.many(self.call)),
            rate_logs=tuple(self.many(self.rate_log)),
        )

    def identity(self) -> Identity:
        self.array(5)
        return Identity(
            agent_id(self.bytes()),
            DisplayName(self.text()),
            created=self.uint(),
            expires=self.maybe(self.uint),
            revoked=self.boolean(),
        )

    def grant(self) -> Grant:
        self.array(7)
        return Grant(
            GrantId(self.uint()),
            agent_id(self.bytes()),
            Capability(self.text()),
            self.constraints(),
            created=self.uint(),
            uses=self.u32(),
            revoked=self.boolean(),
        )

    def constraints(self) -> Constraints:
        self.array(9)
        return Constraints(
            expires=self.uint(),
            entries=self.maybe(lambda: self.set(EntryRef)),
            tags=self.maybe(lambda: self.set(Tag)),
            categories=self.maybe(lambda: self.set(Category)),
            destinations=self.maybe(lambda: self.set(Destination.parse)),
            parameters=self.maybe(lambda: self.set(ParameterName)),
            fields=self.set(EntryField),
            max_uses=self.maybe(self.u32),
            requires_approval=self.boolean(),
        )

    def facts(self) -> EntryFacts:
        self.array(3)
        return EntryFacts(
            self.maybe(lambda: EntryRef(self.text())),
            self.set(Tag),
            self.maybe(lambda: Category(self.text())),
        )

    def request(self) -> Request:
        self.array(8)
        return Request(
            Capability(self.text()),
            entry=self.maybe(self.facts),
            resulting=self.maybe(self.facts),
            result_filter=self.boolean(),
            destination=self.maybe(lambda: Destination.parse(self.text())),
            parameters=self.set(ParameterName),
            fields=self.set(EntryField),
            searched=self.set(EntryField),
        )

    def approval(self) -> Approval:
        self.array(10)
        return Approval(
            ApprovalId(instance_id(self.bytes()), self.uint()),
            agent_id(self.bytes()),
            GrantId(self.uint()),
            operation_digest(self.bytes()),
            self.request(),
            OperationDescription(self.text()),
            requested=self.uint(),
            expires=self.uint(),
            state=ApprovalState(self.uint()),
        )

    def call(self) -> Call:
        self.array(6)
        return Call(
            self.uint(),
            instance_id(self.bytes()),
            agent_id(self.bytes()),
            GrantId(self.uint()),
            expires=self.uint(),
            interrupted=self.boolean(),
        )

    def rate_log(self) -> tuple[AgentId, tuple[int, ...]]:
        self.array(2)
        return agent_id(self.bytes()), tuple(self.many(self.uint))
