# Agent authorization

This specifies how the planned MCP server ([ADR 0012](../decisions/ADR-0012-optimized-mcp.md), a deferred phase) decides whether an AI agent may perform an operation. The [authorization library](../../crates/vault-agent-auth/src/lib.rs) implements policy and decisions in memory, and the [state store](../../crates/vault-agent-store/src/lib.rs) keeps that policy sealed on disk and shares it between processes ([ADR 0010](../decisions/ADR-0010-agent-state-store.md)). Transport authentication, operation execution, result filtering, and audit logging belong to the server and administrator integration.

## Principles

- Deny by default. An operation runs only if a current, unrevoked grant covers it and every check passes.
- The engine decides from server-side state and validated parameters alone. Tool annotations, the client's permission mode, text in arguments, and claims inside tool results or vault data carry no authority.
- The engine is a pure library with no I/O, no MCP types, and no clock or random source of its own: callers pass the time and identifiers, so every decision is reproducible in tests.
- Raw secrets are never an output of any grant.

## Identities

An agent identity is a record the user creates outside MCP (for example `lvault agent add`). It holds a random 128-bit identifier, a display name, the time it was created, and an optional expiry. The MCP server process is started for exactly one identity, named in its launch configuration, and authenticates as it with a per-identity token that the user's launch configuration passes through an environment variable or a file only the user can read. The token is compared in constant time and never logged or returned. Client-supplied names, such as the MCP client's own name, are recorded in the audit log but never used for authorization.

## Capabilities

A grant gives one identity one capability, with optional constraints:

| Capability | Allows | Returns |
| --- | --- | --- |
| `entries.list` | Listing entries | Handle, title, and fields named in the grant (for example category, tags, host) |
| `entries.search` | Searching visible fields | The same as `entries.list` |
| `entries.inspect` | Reading one entry's non-secret fields | Fields named in the grant; never password, notes, hidden fields, or history |
| `entries.create`, `entries.update`, `entries.trash` | Changing entries | Handle and changed field names |
| `generate.password` | Generating a password into a new or existing entry | Handle only; the generated value is stored, not returned |
| `credential.use` | A server-side operation that uses a credential for an approved destination (Phase 27) | The sanitized result of that operation |
| `vault.status` | Lock state and counts | Counts only |

Constraints narrow a grant: entry selectors (handles, tags, categories), destination allowlists (exact scheme, host, and port; no wildcards across registrable domains), allowed parameters, a maximum number of uses, and an expiry. Every grant has an expiry; temporary grants are the default and the longest allowed duration is a setting with a conservative default. A grant may require approval for each use.

Unknown capabilities, constraints, or fields in a grant make it invalid; they are never ignored.

## Decision procedure

For each call the server builds a request from the authenticated identity, the tool's operation, and parameters that have already passed schema validation and server-side checks (destination parsing and allowlist matching, entry existence, size limits). The engine then returns one of: allow, deny with a reason code, or approval required. It checks, in order:

1. The kill switch is off and the identity exists, is not revoked, and has not expired.
2. The identity has capacity under the in-memory concurrency and rate limits. Eligible attempts count toward the rate limit even when denied.
3. A current grant covers the operation and every validated parameter, and it has uses left.
4. If the grant requires approval, an unexpired approval exists for the exact operation digest and grant. Allow consumes the grant use and applicable approval and issues an instance-bound call token.

Reason codes are fixed and never include parameter values or vault data.

## Approval

When approval is required, the server records a pending request containing the identity, capability, a canonical description of the operation without secrets, a digest of the operation, and an expiry (default five minutes). The tool returns `approval_required` with the request identifier. The user approves or denies in a LorexisVault surface outside the MCP client, such as `lvault agent approve <id>` or the desktop app, which shows the same description. An approval is valid once, only for that digest, and only until it expires. The MCP client can neither answer nor forge it.

## Revocation and kill switch

Revoking an identity or grant takes effect for the next decision; calls in progress finish their current step and then fail. The kill switch is part of the sealed agent state. `lvault agent disable` works without unlocking the vault: it leaves an unauthenticated request in the state file that the next operation turns into the kill switch. Clearing the switch needs the state key. While it is set, every decision is deny, the server refuses new calls, and pending approvals are void. Neither can be changed through MCP.

The caller revalidates the call token between steps and finishes it when the call exits. Engaging the kill switch and resetting the clock interrupt live calls even after the switch is cleared. Every call holds a lease of one call timeout. When it ends, the call can no longer be revalidated and its concurrency slot is free, even if the process died. Interrupted calls occupy their slots until they finish or their lease ends. A clock reset discards approvals and rate logs. A grant whose creation time is later than the reset clock survives export and restore and remains inactive until its creation time.

The state store runs every decision, revalidation, finished call, and administrator change as one transaction under an exclusive file lock, and returns a result only after it is committed. Use counts, approvals, rate limits, concurrency, and interruption therefore hold across processes. Any storage or authentication failure denies. Replacing the file with an older valid copy is not detected. A call that passes revalidation just before its lease ends still finishes that step, so operations need their own shorter timeout. The server must derive the digest from the exact operation to execute and verify the selected result filter before returning data.

## Audit log

Every decision is recorded: time, identity, client-reported name, capability, decision, reason code, entry handles, destination host, result size, and duration. Records never contain secrets, passwords, tokens, field values, search text, or full URLs with query strings. The log is append-only from the server's side, bounded in size with rotation, and readable only through LorexisVault commands, not through MCP.

## Resource limits

Per identity: at most four calls in progress, a rate limit (default 60 calls a minute), a per-call timeout (default 10 seconds), a cap on items per result (default 100) and on serialized result size (default 64 KiB). Exceeding a limit returns a typed error and is audited.
