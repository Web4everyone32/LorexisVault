"""Fixtures for the agent state store, and the child processes that share it.

Run as ``python -m tests.integration.agents ROLE STATE``. Clocks are fixed, so
no lease or rate window ends during a race.
"""

import os
import sys
import time
from collections.abc import Callable
from pathlib import Path

from lorexisvault.authorization.model import (
    Allow,
    ApprovalContext,
    ApprovalRequired,
    CallToken,
    Capability,
    Constraints,
    DeniedError,
    Deny,
    EntryFacts,
    Identity,
    Limits,
    ReasonCode,
    Request,
)
from lorexisvault.authorization.store import (
    AdminStore,
    AgentStore,
    AgentStoreError,
    AgentStoreErrorKind,
    Clock,
    system_clock,
)
from lorexisvault.authorization.text import (
    DisplayName,
    EntryRef,
    GrantId,
    OperationDescription,
    agent_id,
    operation_digest,
)
from lorexisvault.crypto import SecretKey
from lorexisvault.storage import StorageError, StorageErrorKind
from lorexisvault.vault_format import v1

T0 = 1_700_000_000_000
VAULT = v1.vault_id(b"\x11" * 16)
AGENT = agent_id(b"\x5a" * 16)
DIGEST = operation_digest(b"\x03" * 32)
DESCRIPTION = "SYNTHETIC-DESCRIPTION trash rec1"
STATUS = Request(Capability.VAULT_STATUS)
TRASH = Request(
    Capability.ENTRIES_TRASH,
    EntryFacts(EntryRef("rec1")),
    approval=ApprovalContext(DIGEST, OperationDescription(DESCRIPTION)),
)
BUSY = AgentStoreError(AgentStoreErrorKind.STORAGE, StorageError(StorageErrorKind.BUSY))


class Hand:
    """A clock the test moves."""

    def __init__(self, offset: int = 0) -> None:
        self.offset = offset

    def __call__(self) -> int:
        return T0 + self.offset


def key() -> SecretKey:
    return SecretKey(b"\x42" * 32)


def hour(**constraints: object) -> Constraints:
    return Constraints(expires=T0 + 3_600_000, **constraints)  # type: ignore[arg-type]


def admin_store(path: Path, limits: Limits | None = None, clock: Clock | None = None) -> AdminStore:
    """New state with one identity."""
    admin = AdminStore.create(path, VAULT, key(), limits or Limits(), clock or Hand())
    identity = Identity(AGENT, DisplayName("Synthetic agent"), T0)
    admin.update(lambda policy, _: policy.add_identity(identity))
    return admin


def server(path: Path, clock: Clock | None = None) -> AgentStore:
    return AgentStore(path, VAULT, key(), AGENT, clock or Hand(1))


def grant(admin: AdminStore, capability: Capability, constraints: Constraints) -> GrantId:
    return admin.update(lambda policy, now: policy.add_grant(AGENT, capability, constraints, now))


def begin(store: AgentStore) -> CallToken:
    decision = store.decide(STATUS).decision
    assert isinstance(decision, Allow), decision
    return decision.call


# ----- Child processes -------------------------------------------------------


def say(line: str) -> None:
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def patiently[T](operation: Callable[[], T]) -> T:
    """Repeat an operation that could not get the lock in time. On a slow disk
    several processes can keep one waiting past its limit; it then changed
    nothing."""
    end = time.monotonic() + 60
    while True:
        try:
            return operation()
        except AgentStoreError as error:
            if error != BUSY or time.monotonic() > end:
                raise


def race(store: AgentStore, request: Request, attempts: int, *, finish: bool) -> None:
    """Decide repeatedly and report each outcome."""
    for _ in range(attempts):
        match patiently(lambda: store.decide(request)).decision:
            case Allow(call=call):
                say("allow")
                if finish:
                    try:
                        store.finish_call(call)
                    except AgentStoreError as error:
                        # The slot stays taken until the lease ends.
                        if error != BUSY:
                            raise
                        say("unfinished")
            case Deny(reason=reason):
                say(reason.value)
            case ApprovalRequired():
                say("approval_required")


def flood(store: AgentStore) -> None:
    """Decide without pause until agents are disabled. The clock moves, so
    every decision writes, denied ones included. A process that the others
    keep away from a slow disk floods the lock as well."""
    end, tried = time.monotonic() + 60, 0
    while time.monotonic() < end:
        try:
            decision = store.decide(STATUS).decision
        except AgentStoreError as error:
            if error != BUSY:
                raise
        else:
            assert isinstance(decision, Deny)
            if decision.reason is ReasonCode.KILL_SWITCH_ENGAGED:
                say("stopped")
                return
            if decision.reason is not ReasonCode.RATE_LIMIT:
                assert decision.reason is ReasonCode.NO_GRANT
                continue
        tried += 1
        if tried == 5:
            say("flooding")
    say("never stopped")


def _die_in_transaction() -> int:
    # Opening reads no clock; a decision reads it while it holds the lock.
    say("in transaction")
    os._exit(3)


def main(role: str, path: Path) -> None:
    clock: Clock = Hand(1)
    if role == "die-in-transaction":
        server(path, _die_in_transaction).decide(STATUS)
        return
    if role == "flood":
        clock = system_clock
    store = server(path, clock)
    say("ready")
    sys.stdin.readline()
    match role:
        case "use":
            race(store, STATUS, 6, finish=True)
        case "hold":
            race(store, STATUS, 2, finish=False)
        case "approved":
            race(store, TRASH, 1, finish=True)
        case "flood":
            flood(store)
        case "live-call":
            call = begin(store)
            store.revalidate(call)
            say("started")
            sys.stdin.readline()
            try:
                store.revalidate(call)
                say("still running")
            except DeniedError as denied:
                say(denied.kind.value)
        case "die-after-allow":
            begin(store)
            os._exit(3)
        case _:
            raise ValueError(role)


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]))
