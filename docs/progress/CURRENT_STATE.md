# Current state

Updated 2026-12-22. `main` is at `9fc2da2`, the merge of [pull request 3](https://github.com/Web4everyone32/LorexisVault/pull/3). The workspace MSRV is Rust 1.89 ([ADR 0006](../decisions/ADR-0006-sqlite-binding.md)). Nothing has been released; see [release status](RELEASE_STATUS.md).

## Implemented on main

- `vault-crypto` and `vault-format`: the cryptographic adapter and the strict v1 COSE, SQLite, and age codecs.
- `vault-core`: unlock, record changes, passphrase change, key rotation, re-keying, and entry encoding v2 with length padding, password history, custom fields, categories, and trash.
- `vault-storage`: SQLite persistence with compare-and-swap commits, crash recovery, backups, a publishing fallback for file systems without hard links, and cleanup of its own stale temporary files.
- `vault-recovery`: age v1 export and restore. A restore is verified before it is published.
- `lvault`: the vault commands, protected prompts, configuration, and shell completions. `lvault --help` lists them.

## In progress

Branch `feat/agent-authorization` integrates the pure `vault-agent-auth` engine from `agent-auth-engine` through `91c5d6b`, with independent review fixes for clock-reset restore and in-flight interruption. The MCP SDK decision is recorded. The standalone server, administrator commands, authenticated durable policy state, and cross-process enforcement remain open.

## Not implemented

`import`, rollback protection, schema migration, a post-quantum recovery recipient, the MCP server and agent commands, the desktop application, and signed releases. See the [roadmap](../../ROADMAP.md).

## Not verified

fish completion syntax, interactive prompts in a Windows console, real FAT or exFAT volumes, and any MCP performance claim. No external security audit has taken place.

## Continuation handoff

Read [next tasks](NEXT_TASKS.md), [known issues](KNOWN_ISSUES.md), [test evidence](TEST_EVIDENCE.md), [CLAUDE.md](../../CLAUDE.md), and [AGENTS.md](../../AGENTS.md). Compare them with `git status`, `git worktree list`, and `git log`.
