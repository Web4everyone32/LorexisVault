# ADR 0012: Optimized MCP with dynamic tool discovery

**Status** Accepted on 2026-12-23 by maintainer decision, as a direction for a future, deferred roadmap phase. Nothing is implemented and no dependency is added. It replaces the Code Mode direction of [ADR 0009](ADR-0009-mcp-and-code-mode.md). The security rules of ADR 0009 stay in force.

## Context

ADR 0009 planned an MCP server shaped around Code Mode, where the client's model writes code that calls the tools. That has three weaknesses as the main direction:

- It depends on an experimental feature that is off by default in one client.
- The generated code runs outside any sandbox that LorexisVault controls, so every result it receives must be treated as exposed.
- Its benefit, less context used by tool definitions and intermediate results, can also be sought in the server, where any MCP client can use it.

## Decision

The planned architecture is an ordinary MCP server that keeps context small by itself.

1. **Lazy loading.** The client first sees a few discovery tools. Other tool definitions are loaded only when they are needed.
2. **Schemas on demand.** Search returns names and short summaries. A full schema is sent only for a tool that is asked for.
3. **Semantic tool search without an LLM.** Discovery must find a tool by meaning as well as by exact words, and must run locally. BM25 ranking with synonyms and metadata is the baseline. A local embedding model is a possible later step and needs its own dependency review and measured benefit.
4. **Permission-aware discovery.** Search, lists, descriptions and errors never reveal that a tool exists if the agent may not use it.
5. **Discovery is not authorization.** Every call is decided separately by the [authorization engine](../security/AGENT_AUTHORIZATION.md).
6. **Small answers.** Filtering, aggregation, field selection, pagination and response limits happen in the server.
7. **Credential isolation.** No tool returns a password, note, hidden field, key or token. An operation that needs a credential runs in the server and returns only its sanitized result.
8. **Human approval.** Sensitive operations need approval in a LorexisVault window or terminal, never through the MCP client.
9. **Audit log.** Each call is recorded without parameters or secrets. No MCP tool can read or change the log.
10. **Compatibility.** Claude Desktop and Claude Code are the first test targets. The server uses standard `tools/list` and `tools/call`, so it needs no client-specific feature.
11. **Measured claims only.** Benchmarks compare it with standard MCP for token use, latency, search quality and authorization. No improvement is claimed before results are published.

12. **No generated code.** LorexisVault never runs AI-generated code, and no tool accepts code to run.

This replaces Code Mode completely. Nothing in the design depends on it, and no client gets extra access by using it.

## Consequences

- [Phase 25](../../ROADMAP.md#phase-25--optimized-mcp-with-dynamic-tool-discovery) holds the work. It is not part of any current release and does not block one.
- Discovery adds round trips. With few tools, sending every definition may be cheaper, so the benchmarks must include small registries.
- Some clients read the tool list only once. Those need a mode that lists every permitted tool.
- The server SDK stays a reviewed candidate in the [dependency register](../progress/DEPENDENCY_REGISTER.md#mcp-sdk-review). Review it again when the phase starts.
- How an unlocked vault serves this process is still undecided, and must be settled before any vault tool is built.
