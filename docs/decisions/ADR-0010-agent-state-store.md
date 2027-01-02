# ADR 0010 — Durable agent authorization state

> The code moved to `lorexisvault/authorization` and `lorexisvault/storage` with [ADR 0013](ADR-0013-python-and-qt.md). The decision is unchanged.

**Status** Accepted and implemented. No server or administrator command uses it yet.

## Context

[Agent authorization](../security/AGENT_AUTHORIZATION.md) needs identities, grants, use counts, approvals, rate logs, and calls in progress to survive restarts and to hold across several server processes and the administrator's commands. The engine in `vault-agent-auth` decides in memory and performs no I/O.

## Decision

1. **A separate file.** State lives in its own SQLite file with its own application identifier and schema version. The v1 vault schema is checked exactly, so the state cannot share the vault file, and state changes on every call while the vault does not. The file is not part of vault backups, exports, or restores: a restored vault starts without agents.
2. **One row, one lock.** The file holds one row: the vault identifier, a random state identifier, a disable flag, and one sealed object. Every decision, revalidation, finished call, and administrator change is one `BEGIN IMMEDIATE` transaction that loads, authenticates, decides, and commits. The clock is read after the lock is taken. A result is returned only after the commit succeeded. Any failure, including an unknown commit outcome, is an error that callers treat as a denial; a use may then be spent without a call, never the reverse. The file is opened again for each transaction, so a process never keeps deciding against a file that was deleted or replaced, and a changed state identifier is an error.
3. **Existing cryptography.** The state is sealed as a v1 `COSE_Encrypt` object with a fresh content key and IV for every write. The authenticated context is a new role, 2, with the vault and state identifiers. The plaintext is versioned, positional CBOR. Decoding accepts only bytes that encode back to themselves and rebuilds every value through the engine's validating constructors, so unknown versions, capabilities, fields, extra items, and other orderings are errors.
4. **Key.** The key is a subkey of the vault key: HKDF-SHA-256 with a context naming the purpose, the vault identifier, and the key generation. `vault-core` derives it and never hands out the vault key. It opens agent state and nothing in the vault. A locked vault therefore means no key and no decisions.
5. **Key rotation.** Rotating the vault key changes the subkey. The administrator surface derives both subkeys, commits the vault, and then reseals the state. The two files cannot change atomically. A crash in between leaves state that no longer authenticates, so every agent is denied until the user creates new state. Grants are short-lived by default, so failing closed is preferred to keeping an old key.
6. **Disabling without the key.** `lvault agent disable` has to work while the vault is locked. It sets the unauthenticated disable flag. The next authenticated transaction turns the flag into the engine's kill switch, which voids approvals and interrupts calls, and clears the flag. Only the key can clear the kill switch.
7. **Leases.** Calls in progress are stored so the concurrency limit and interruption hold across processes. Each lasts one call timeout. After that its slot is free and the call can no longer be revalidated, so a crashed process cannot hold a slot for longer.
8. **Limits are stored** with the state, so processes with different settings cannot disagree about the same counters.
9. **Durable commits.** Connections use `synchronous = EXTRA`, which flushes the directory after the journal is removed, and `fullfsync` for macOS. Without this a power loss could undo a commit that was already reported.
10. **Bounded size.** The sealed state is at most 1 MiB. Selector sets and requests have member limits, and the last 256 KiB are kept for what agents add, so adding grants is refused before decisions fail. Ended grants are removed only by an explicit administrator action, because a clock reset can revive a grant that only seemed expired.

`vault-storage` owns the file, its schema, and its transactions, and sees only opaque bytes. A new crate, `vault-agent-store`, owns sealing, encoding, and the locked use of the engine. The engine keeps its empty dependency list.

## Consequences

- **No rollback protection.** Someone who can write the file can replace it with an older valid copy. That restores spent uses, consumed approvals, revoked grants, and a cleared kill switch, up to the grants' expiry. They can also delete the file or clear the disable flag before it takes effect. Detecting this needs the trusted freshness reference that the vault itself also lacks.
- **The server process is trusted.** It holds the state key, so a compromised server could write any state. The separation between the agent and administrator interfaces is by type, not a security boundary.
- **A step can outlast its lease.** Revalidation happens between steps. A call that passes it just before the lease ends finishes that step. Operations need their own timeout shorter than the lease.
- **Windows and power loss.** SQLite does not flush directories on Windows, so a power loss right after a commit might still undo it there.
- An administrator who clears the kill switch at the moment a disable request arrives clears that request too. Calls are still interrupted and approvals voided.
- The file must always be opened by the same path. Through a link, SQLite could miss a crashed writer's journal.
- Every call costs at least two synchronized writes. That cost has not been measured.
- The state is never created or repaired automatically. Missing, damaged, or foreign state denies.

## Alternatives

A table in the vault file would have required a new vault format version and mixed two write rates. A plain file with a lock file would have needed its own crash recovery. A lock-holding daemon would have solved sharing, but adds a process that must be running and authenticated. A random state key wrapped in the vault would survive rotation, but needs a new record type in the vault format.
