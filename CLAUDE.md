# Claude Code instructions for LorexisVault

[AGENTS.md](AGENTS.md) holds the shared engineering, security, dependency, validation, and Git rules. Follow it; this file adds only Claude Code session practice and must not contradict it.

## Session start

1. Read [ROADMAP.md](ROADMAP.md), [current state](docs/progress/CURRENT_STATE.md), [next tasks](docs/progress/NEXT_TASKS.md), and [test evidence](docs/progress/TEST_EVIDENCE.md).
2. Inspect `git status`, branches, `git worktree list`, and unpushed commits. Preserve existing work in agent worktrees under `.claude/worktrees/`.
3. Verify the last recorded milestone against the code before resuming the next dependency-ready task.

## Build notes

- LorexisVault is desktop first ([ADR 0011](docs/decisions/ADR-0011-desktop-application.md)). Its rules on secrets, IPC and paths apply to every desktop change.
- The workspace MSRV is Rust 1.92, required by Tauri.
- The desktop interface lives in `apps/desktop`: `npm ci`, then `npm run check`, `npm test`, `npm run build`, and `npm run tauri -- build`. Install scripts are disabled in `.npmrc`. Plain `cargo test` skips the desktop crate; `--workspace` includes it and needs WebKitGTK on Linux.
- Bundled SQLite needs a C compiler. scrypt work factor 18 makes recovery tests slow in debug builds; do not lower production parameters to speed them up.
- Python interoperability checks need `cryptography==49.0.0`: `cose_fixture.py`, `cose_fixture.py --verify-rust target/tmp/rust-v1-vault.json`, `age_fixture.py`, and `age_fixture.py --verify-rust target/tmp/rust-recovery.age`.

## MCP

[ADR 0012](docs/decisions/ADR-0012-optimized-mcp.md) sets the direction, optimized MCP with dynamic tool discovery, as a future roadmap phase. Do not implement it or add its dependencies until the maintainer starts that phase. Code Mode is not on the roadmap. The security rules of [ADR 0009](docs/decisions/ADR-0009-mcp-and-code-mode.md) still apply. Keep MCP code out of `vault-core`, `vault-storage`, and `vault-recovery`. Never execute model-generated code in any LorexisVault component, never return secrets through MCP, and never let an MCP tool grant, approve, revoke, disable, or read the audit log. Do not claim token or latency improvements without the benchmark results described in the [MCP architecture](docs/architecture/MCP_ARCHITECTURE.md#measurement).

## Subagents

Give each subagent exclusive files and an isolated worktree. The lead owns root Cargo metadata, the lockfile, AGENTS.md, this file, the roadmap, and docs/progress, and integrates and re-validates every contribution. An implementing agent never reviews its own work.

## Before handoff

Update docs/progress with verified facts, commit hashes, CI results, and the next executable tasks.
