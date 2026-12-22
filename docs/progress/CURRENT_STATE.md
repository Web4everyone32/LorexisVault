# Current state

Updated 2026-12-22. `main` is at `9fc2da2`, the merge of [pull request 3](https://github.com/Web4everyone32/LorexisVault/pull/3). The workspace MSRV is Rust 1.89 ([ADR 0006](../decisions/ADR-0006-sqlite-binding.md)). Nothing has been released; see [release status](RELEASE_STATUS.md).

## Implemented on main

- `vault-crypto` and `vault-format`: the cryptographic adapter and the strict v1 COSE, SQLite, and age codecs.
- `vault-core`: unlock, record changes, passphrase change, key rotation, re-keying, and entry encoding v2 with length padding, password history, custom fields, categories, and trash.
- `vault-storage`: SQLite persistence with compare-and-swap commits, crash recovery, backups, a publishing fallback for file systems without hard links, and cleanup of its own stale temporary files.
- `vault-recovery`: age v1 export and restore. A restore is verified before it is published.
- `lvault`: the vault commands, protected prompts, configuration, and shell completions. `lvault --help` lists them.

## In progress

- [Pull request 4](https://github.com/Web4everyone32/LorexisVault/pull/4), branch `feat/agent-authorization`: the pure `vault-agent-auth` engine. Every hosted job passed at `b160383` except macOS, which never started because GitHub had no free runner. Rerun it; do not merge before it passes.
- Branch `feat/agent-state-store`, stacked on it: calls with leases in the engine, the agent state file in `vault-storage`, and `vault-agent-store`, which seals the state and shares it between processes ([ADR 0010](../decisions/ADR-0010-agent-state-store.md)). Verified on Windows; Linux and macOS depend on its hosted checks. Merge it after pull request 4, with `main` as its base.

The standalone server and the administrator commands remain open.

## Not implemented

`import`, rollback protection, schema migration, a post-quantum recovery recipient, the MCP server and agent commands, the desktop application, and signed releases. See the [roadmap](../../ROADMAP.md).

## Not verified

fish completion syntax, interactive prompts in a Windows console, real FAT or exFAT volumes, and any MCP performance claim. No external security audit has taken place.

## Continuation handoff

Read [next tasks](NEXT_TASKS.md), [known issues](KNOWN_ISSUES.md), [test evidence](TEST_EVIDENCE.md), [CLAUDE.md](../../CLAUDE.md), and [AGENTS.md](../../AGENTS.md). Compare them with `git status`, `git worktree list`, and `git log`.
