# Agent authorization

This specifies how the MCP server ([ADR 0009](../decisions/ADR-0009-mcp-and-code-mode.md)) decides whether an AI agent may perform an operation. It is not the maintainer's development authorization, which is in [docs/progress](../progress/AUTHORIZATION.md). Nothing here is implemented yet.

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
2. A grant names this capability, is current at the supplied time, has uses left, and its constraints match every parameter.
3. Resource limits for the identity are not exceeded (concurrency, rate, and result size).
4. If the grant requires approval, an unexpired approval exists for the exact operation digest.

Reason codes are fixed and never include parameter values or vault data.

## Approval

When approval is required, the server records a pending request containing the identity, capability, a canonical description of the operation without secrets, a digest of the operation, and an expiry (default five minutes). The tool returns `approval_required` with the request identifier. The user approves or denies in a LorexisVault surface outside the MCP client, such as `lvault agent approve <id>` or the desktop app, which shows the same description. An approval is valid once, only for that digest, and only until it expires. The MCP client can neither answer nor forge it.

## Revocation and kill switch

Revoking an identity or grant takes effect for the next decision; calls in progress finish their current step and then fail. The kill switch is a flag in the vault's local configuration that the user sets with `lvault agent disable`; while it is set, every decision is deny, the server refuses new calls, and pending approvals are void. Neither can be changed through MCP.

## Audit log

Every decision is recorded: time, identity, client-reported name, capability, decision, reason code, entry handles, destination host, result size, and duration. Records never contain secrets, passwords, tokens, field values, search text, or full URLs with query strings. The log is append-only from the server's side, bounded in size with rotation, and readable only through LorexisVault commands, not through MCP.

## Resource limits

Per identity: at most four calls in progress, a rate limit (default 60 calls a minute), a per-call timeout (default 10 seconds), a cap on items per result (default 100) and on serialized result size (default 64 KiB). Exceeding a limit returns a typed error and is audited.
