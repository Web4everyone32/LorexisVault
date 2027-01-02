"""Durable agent authorization state shared by several processes (ADR 0010).

The state of a :class:`Policy` is sealed into one row of an SQLite file. Every
operation is one transaction under the file's write lock: load, authenticate,
restore, decide or change, and commit. A result is returned only after the
commit succeeded.

- :class:`AdminStore` is for the administrator surface. It creates the file
  and changes identities, grants, approvals, and the kill switch.
- :class:`AgentStore` is for a server process that serves one identity. It can
  decide, revalidate, and finish calls, and nothing else. Both hold the same
  key, so the separation is by interface.
- :func:`request_disable` turns agents off without a key.

**An error is a denial.** When anything here fails, the operation it was asked
about must not run or continue. State is never created, repaired, or reset as
a side effect.

The file proves who wrote it, not that it is the newest version: replacing it
with an older valid copy is not detected.
"""

import enum
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from lorexisvault.crypto import (
    CryptoError,
    CryptoErrorKind,
    SealedContent,
    SecretKey,
    open_content,
    random_bytes,
    seal_content,
)
from lorexisvault.storage import (
    MAX_AGENT_STATE_BYTES,
    AgentStateFile,
    AgentStateRow,
    StorageError,
    StorageErrorKind,
)
from lorexisvault.utilities.errors import KindError
from lorexisvault.vault_format import FormatError, FormatErrorKind, v1
from lorexisvault.vault_format.v1 import AgentStateId, EncryptedObject, VaultId

from . import codec
from .model import Allow, CallToken, Decision, DeniedError, Grant, LimitError, Limits, Request
from .policy import AdminError, Policy, PolicyState, RestoreError
from .text import AgentId, InstanceId, instance_id

RESERVED_BYTES = 256 * 1024
"""Space kept free for what agents add when an administrator adds identities or
grants."""

type Clock = Callable[[], int]
"""Supplies the time in milliseconds. It is called after the lock is taken."""


def system_clock() -> int:
    """The system time. One before the Unix epoch reads as the epoch, which the
    policy's own clock then overrides."""
    return max(time.time_ns() // 1_000_000, 0)


class AgentStoreErrorKind(enum.Enum):
    STORAGE = "agent state file"
    """The detail is the :class:`StorageError`."""
    WRONG_VAULT = "agent state belongs to another vault"
    REPLACED = "agent state file was replaced"
    UNAUTHENTICATED = "agent state does not authenticate"
    """The key is wrong, as after a key rotation, or the file was altered."""
    UNSUPPORTED_VERSION = "unsupported agent state version"
    INVALID_ENCODING = "agent state encoding is invalid"
    INVALID_STATE = "agent state is inconsistent"
    """The detail is the :class:`RestoreError`."""
    INVALID_LIMITS = "agent limits are invalid"
    TOO_LARGE = "agent state is too large or the disk is full"
    """Nothing was stored. :meth:`Policy.remove_ended_grants` makes room."""
    ADMIN = "administrator change refused"
    """The detail is the :class:`AdminError`."""
    CRYPTO = "cryptographic failure"
    """The detail is the :class:`CryptoError`."""


class AgentStoreError(KindError[AgentStoreErrorKind]):
    """An operation on the stored state failed. Carries no stored data."""

    def __str__(self) -> str:
        if self.kind is AgentStoreErrorKind.ADMIN:
            return str(self.detail)
        if self.detail == StorageError(StorageErrorKind.NOT_FOUND):
            return "agent state file not found"
        return super().__str__()


@dataclass(frozen=True, slots=True)
class Outcome:
    """A committed decision."""

    decision: Decision
    grant: Grant | None
    """For an allowed call, the grant as it stood, to filter results with."""


def request_disable(path: Path) -> None:
    """Record the user's request to turn agents off, without a key.

    The next operation of any store applies it as the kill switch. Everything
    is then denied until an administrator with the key clears the switch. A
    missing file already denies everything.
    """
    try:
        AgentStateFile(path).request_disable()
    except StorageError as error:
        raise _storage_failure(error) from None


class _Store:
    """The shared core of both stores."""

    def __init__(
        self, path: Path, vault_id: VaultId, key: SecretKey, clock: Clock, *, patient: bool
    ) -> None:
        self._file = AgentStateFile(path)
        self._vault_id = vault_id
        self._key = key
        self._clock = clock
        self._patient = patient
        self._instance = _random_instance()

        def check(row: AgentStateRow) -> tuple[None, tuple[AgentStateId, Limits]]:
            # Report inconsistent state now instead of on the first call.
            limits, _ = self._open_row(row)
            return None, (row.state_id, limits)

        self._state_id, self.limits = self._locked(check)

    def _locked[T](self, change: Callable[[AgentStateRow], tuple[bytes | None, T]]) -> T:
        try:
            return self._file.update(change, patient=self._patient)
        except StorageError as error:
            raise _storage_failure(error) from None

    def _open_row(self, row: AgentStateRow) -> tuple[Limits, Policy]:
        if row.vault_id != self._vault_id:
            raise AgentStoreError(AgentStoreErrorKind.WRONG_VAULT)
        limits, state = _unseal(self._key, row)
        try:
            return limits, Policy.restore(limits, self._instance, state)
        except RestoreError as error:
            raise AgentStoreError(AgentStoreErrorKind.INVALID_STATE, error) from None

    def _current(self, row: AgentStateRow) -> tuple[Limits, Policy]:
        if row.state_id != self._state_id:
            raise AgentStoreError(AgentStoreErrorKind.REPLACED)
        return self._open_row(row)

    def transact[T](self, operation: Callable[[Policy, int], T]) -> T:
        """Run ``operation`` and return its value once the result is stored.

        If it raises :class:`AdminError`, or its result does not fit, only what
        happened before it is stored: the clock, expiry, and a disable request.
        """
        value, failure = self._locked(lambda row: self._run(row, operation))
        if failure:
            raise failure
        assert value is not None
        return value[0]

    def _run[T](
        self, row: AgentStateRow, operation: Callable[[Policy, int], T]
    ) -> tuple[bytes | None, tuple[tuple[T] | None, AgentStoreError | None]]:
        limits, policy = self._current(row)
        stored = policy.export_state()
        # The lock is held, so no other process can store a later time.
        now = self._clock()
        policy.prune(now)
        if row.disable_requested:
            policy.set_kill_switch(True)
        baseline = policy.export_state()
        value: tuple[T] | None = None
        failure: AgentStoreError | None = None
        try:
            value = (operation(policy, now),)
            state = policy.export_state()
        except AdminError as error:
            failure = AgentStoreError(AgentStoreErrorKind.ADMIN, error)
            state = baseline
        if state == stored and not row.disable_requested:
            return None, (value, failure)

        adds_records = state.next_grant != baseline.next_grant or len(state.identities) > len(
            baseline.identities
        )
        limit = MAX_AGENT_STATE_BYTES - (RESERVED_BYTES if adds_records else 0)
        sealed = self._seal(limits, state, limit)
        if sealed is None:
            failure = AgentStoreError(AgentStoreErrorKind.TOO_LARGE)
            sealed = self._seal(limits, baseline, MAX_AGENT_STATE_BYTES)
            if sealed is None:
                raise failure
            return sealed, (None, failure)
        return sealed, (value, failure)

    def _seal(self, limits: Limits, state: PolicyState, limit: int) -> bytes | None:
        sealed = _seal(self._key, self._vault_id, self._state_id, limits, state)
        return sealed if sealed is not None and len(sealed) <= limit else None

    def reseal(self, key: SecretKey) -> None:
        def change(row: AgentStateRow) -> tuple[bytes, None]:
            limits, policy = self._current(row)
            if row.disable_requested:
                policy.set_kill_switch(True)
            sealed = _seal(key, self._vault_id, self._state_id, limits, policy.export_state())
            if sealed is None:
                raise AgentStoreError(AgentStoreErrorKind.TOO_LARGE)
            return sealed, None

        self._locked(change)
        self._key = key


class AdminStore:
    """The administrator's access. It must never be reachable by an agent."""

    def __init__(
        self, path: Path, vault_id: VaultId, key: SecretKey, clock: Clock = system_clock
    ) -> None:
        """Open existing state with the key from ``agent_state_key``."""
        self._store = _Store(path, vault_id, key, clock, patient=True)

    @classmethod
    def create(
        cls,
        path: Path,
        vault_id: VaultId,
        key: SecretKey,
        limits: Limits,
        clock: Clock = system_clock,
    ) -> "AdminStore":
        """Create the file, without replacing one, and open it.

        It has no identities, and agents are enabled. The limits are stored and
        apply to every process.
        """
        try:
            policy = Policy(limits, _random_instance(), kill_switch=False)
        except LimitError:
            raise AgentStoreError(AgentStoreErrorKind.INVALID_LIMITS) from None
        state_id = v1.agent_state_id(_random())
        sealed = _seal(key, vault_id, state_id, limits, policy.export_state())
        assert sealed is not None
        try:
            AgentStateFile(path).create(AgentStateRow(vault_id, state_id, False, sealed))
        except StorageError as error:
            raise _storage_failure(error) from None
        return cls(path, vault_id, key, clock)

    def update[T](self, change: Callable[[Policy, int], T]) -> T:
        """Run administrator changes, or only reads, in one transaction.

        ``change`` receives the policy and the time read under the lock. If it
        raises :class:`AdminError`, none of its changes are stored. After any
        other failure, assume the change did not happen and check again.
        """
        return self._store.transact(change)

    def reseal(self, key: SecretKey) -> None:
        """Seal the state under a new key, after a committed key rotation.

        Processes that hold the old key are denied from then on. If this fails,
        the store keeps using the old key. The commit itself may in rare cases
        still have taken effect, so try the new key before giving up.
        """
        self._store.reseal(key)


class AgentStore:
    """One server process's access, for the one identity it authenticated."""

    def __init__(
        self,
        path: Path,
        vault_id: VaultId,
        key: SecretKey,
        agent: AgentId,
        clock: Clock = system_clock,
    ) -> None:
        self._store = _Store(path, vault_id, key, clock, patient=False)
        self.agent = agent

    @property
    def limits(self) -> Limits:
        """The stored limits, which never change for a given file. The server
        enforces the call timeout and the result caps."""
        return self._store.limits

    def decide(self, request: Request) -> Outcome:
        """Decide one request and store the outcome."""

        def operation(policy: Policy, now: int) -> Outcome:
            gate = policy.gate(self.agent)
            decision = gate.decide(request, now)
            grant = gate.grant(decision.grant) if isinstance(decision, Allow) else None
            return Outcome(decision, grant)

        return self._store.transact(operation)

    def revalidate(self, call: CallToken) -> None:
        """Raise if a call must stop, including when it cannot be checked."""

        def operation(policy: Policy, now: int) -> DeniedError | None:
            try:
                policy.gate(self.agent).revalidate(call, now)
            except DeniedError as denied:
                return denied
            return None

        if denied := self._store.transact(operation):
            raise denied

    def finish_call(self, call: CallToken) -> None:
        """End an allowed call. If this fails, its slot is freed when its lease
        ends."""
        self._store.transact(lambda policy, _: policy.gate(self.agent).finish_call(call))


def _storage_failure(error: StorageError) -> AgentStoreError:
    if error.kind is StorageErrorKind.TOO_LARGE:
        return AgentStoreError(AgentStoreErrorKind.TOO_LARGE)
    return AgentStoreError(AgentStoreErrorKind.STORAGE, error)


def _random() -> bytes:
    try:
        return random_bytes(16)
    except CryptoError as error:
        raise AgentStoreError(AgentStoreErrorKind.CRYPTO, error) from None


def _random_instance() -> InstanceId:
    return instance_id(_random())


def _context(vault_id: VaultId, state_id: AgentStateId) -> bytes:
    return v1.enc_structure(v1.agent_state_context(vault_id, state_id))


def _seal(
    key: SecretKey, vault_id: VaultId, state_id: AgentStateId, limits: Limits, state: PolicyState
) -> bytes | None:
    """The sealed object, or ``None`` if it exceeds the format's limit."""
    plaintext = codec.encode(limits, state)
    try:
        sealed = seal_content(key, _context(vault_id, state_id), plaintext)
        return v1.encode_object(
            EncryptedObject(sealed.iv, sealed.ciphertext_and_tag, sealed.wrapped_content_key)
        )
    except CryptoError as error:
        raise AgentStoreError(AgentStoreErrorKind.CRYPTO, error) from None
    except FormatError as error:
        if error.kind is FormatErrorKind.TOO_LARGE:
            return None
        raise AgentStoreError(AgentStoreErrorKind.INVALID_ENCODING) from None


def _unseal(key: SecretKey, row: AgentStateRow) -> tuple[Limits, PolicyState]:
    try:
        sealed = v1.decode_object(row.sealed_state)
        content = SealedContent(sealed.iv, sealed.ciphertext_and_tag, sealed.wrapped_content_key)
        opened = open_content(key, _context(row.vault_id, row.state_id), content)
    except FormatError:
        raise AgentStoreError(AgentStoreErrorKind.UNAUTHENTICATED) from None
    except CryptoError as error:
        if error.kind is CryptoErrorKind.AUTHENTICATION_FAILED:
            raise AgentStoreError(AgentStoreErrorKind.UNAUTHENTICATED) from None
        raise AgentStoreError(AgentStoreErrorKind.CRYPTO, error) from None
    with opened as plaintext:
        try:
            return codec.decode(bytes(plaintext.expose_secret()))
        except FormatError as error:
            if error.kind is FormatErrorKind.UNSUPPORTED_VERSION:
                raise AgentStoreError(AgentStoreErrorKind.UNSUPPORTED_VERSION) from None
            raise AgentStoreError(AgentStoreErrorKind.INVALID_ENCODING) from None
