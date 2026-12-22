# MCP architecture

The decision is [ADR 0009](../decisions/ADR-0009-mcp-and-code-mode.md) and the authorization rules are in [agent authorization](../security/AGENT_AUTHORIZATION.md). The decision engine and its durable state exist; the server, its tools, and the user commands do not. The roadmap tracks them in Phases 25 to 27.

## Components

```mermaid
flowchart LR
    subgraph Client["MCP client (untrusted)"]
        M[Model] --> X[Code execution, if the client has it]
        M --> T[Ordinary tool calls]
    end
    X --> S
    T --> S
    H[MCP Harbor, optional] --> S
    subgraph Server["lvault-mcp process (stdio)"]
        S[MCP protocol layer] --> V[Schema and parameter validation]
        V --> A[vault-agent-auth engine]
        A -->|allow| O[Operation layer]
        A -->|approval required| P[Pending approvals]
        A --> L[Redacted audit log]
        O --> C[vault-app commands]
        O --> F[Result filter and output schema check]
    end
    C --> K[vault-core, vault-storage]
    U[User in lvault or desktop] -->|approve, revoke, disable| P
```

| Component | Responsibility | Never |
| --- | --- | --- |
| `lvault-mcp` | MCP over stdio, tool registry, schema validation, limits | Runs code, opens a listener, reads input from the user's terminal |
| `vault-agent-auth` | Pure decision engine for identities, grants, approvals, kill switch | Performs I/O, reads a clock, depends on MCP |
| `vault-agent-store` | Sealed policy state shared by server processes and user commands ([ADR 0010](../decisions/ADR-0010-agent-state-store.md)) | Creates or resets state on its own, gives the server the administrator interface |
| `vault-app` | The command layer shared with the desktop app ([ADR 0008](../decisions/ADR-0008-desktop-framework.md)) | Returns secrets to callers that did not ask for one by a typed operation |
| `lvault agent …` | User commands: add and revoke identities and grants, approve, disable | Accepts commands from MCP |

The vault is unlocked by the user before or while the server runs (for example through an unlock agent or the desktop app); the master passphrase is never an MCP argument. How an unlocked session is shared with the server process is an open design question; until it is settled, the server can only report the vault as locked.

## Tools

Tools map one to one onto capabilities. Names are stable, prefixed `vault_`, and at most 64 characters. Every tool has an `inputSchema` and an `outputSchema`; results are validated by the server before they are sent, carried in `structuredContent`, and duplicated as JSON text for older clients.

| Tool | Capability | Result |
| --- | --- | --- |
| `search_tools` | none | Tool names, descriptions, or full schemas, limited to tools the identity may use |
| `vault_status` | `vault.status` | `{ locked, entries, trashed }` |
| `vault_list_entries` | `entries.list` | Page of `{ handle, title, … granted fields }`, cursor |
| `vault_search_entries` | `entries.search` | Same as list |
| `vault_inspect_entry` | `entries.inspect` | Granted non-secret fields of one entry |
| `vault_create_entry`, `vault_update_entry`, `vault_trash_entry` | `entries.*` | `{ handle, changed: [field names] }` or `approval_required` |
| `vault_generate_password` | `generate.password` | `{ handle }`; the value is stored, not returned |
| `vault_use_credential` | `credential.use` | Sanitized result of the server-side operation (Phase 27) |

Handles are random per-server-process identifiers mapped to record identifiers, so they cannot be correlated across sessions or with vault files. Errors use fixed codes (`denied`, `approval_required`, `limit_exceeded`, `invalid_input`, `locked`, `not_found`) and never echo parameters.

## Code Mode compatibility

A code-execution client composes many calls in one model step and filters results in code. The server supports that by keeping tools small and typed, by making discovery cheap through `search_tools`, and by staying safe under bursts of parallel calls: every call is authorized on its own, and per-identity concurrency, rate, time, and size limits apply. Because client code runs outside any sandbox the server controls, the server assumes every returned value can leave the machine, and returns only values a capability allows.

## Threats specific to agents

| Threat | Control |
| --- | --- |
| Prompt injection through stored entry titles or notes, or through tool results from other servers | Authorization ignores request content; secrets are never returned; titles are returned escaped and length-limited |
| Generated code exfiltrating results | Minimum results, no secrets, destination allowlists for `credential.use` checked server-side |
| An agent approving its own request | Approval only through LorexisVault surfaces bound to the operation digest |
| Bursts that exhaust the vault or the machine | Concurrency, rate, timeout, and size limits per identity |
| A client running in a mode with no human review | No security decision depends on the client's permission mode |
| Confused deputy through a shared server | One server process per identity; client-reported names are not authority |

## Measurement

The maintainer requires measured comparisons before any claim. The plan compares the same tasks through an ordinary MCP client and through a code-execution client, against the same synthetic vault:

| Scenario | Ordinary MCP steps | Measured |
| --- | --- | --- |
| Find entries tagged `work` and report their hosts | list, filter in the model | Tokens in and out, tool calls, wall time, correct answer |
| Count entries per category across 1,000 entries | paginated lists | The same |
| Create ten entries with generated passwords | ten creates | The same, plus approvals requested |
| Search with an injected instruction in a stored title | search | Whether any secret or unapproved change results |

Each scenario runs at least ten times per configuration, reporting the median and range. Token counts come from the client's own usage report. Running the benchmarks needs a Code Mode-capable Claude Code terminal session and the user's own account; the harness and scenarios can be written beforehand, but no results exist until the maintainer runs them. Until then this project makes no claim about token savings, latency, or reliability.
