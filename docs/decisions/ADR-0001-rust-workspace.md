# ADR 0001 — Rust workspace

**Status** Accepted and implemented in the repository scaffold.

## Context

The repository needs one toolchain and dependency resolution policy while keeping client interfaces separate from vault operations.

## Decision

Use a virtual Cargo workspace, Rust edition 2024, and resolver 3. Inherit package metadata and `unsafe_code = "forbid"` in each member. Commit `Cargo.lock` and use locked verification commands. Keep publishing disabled until maintainers explicitly authorize distribution. Begin with separate `lvault` and `vault-core` members.

The root manifest sets Rust 1.88.0 as the minimum supported version. `vault-storage` and `vault-recovery` override it with Rust 1.89 for a SQLite security fix; see [ADR 0006](ADR-0006-sqlite-binding.md). Resolver 3 can consider Rust version compatibility during dependency resolution. A separate CI invocation exercises the declared minimum. [Rust Edition Guide](https://doc.rust-lang.org/stable/edition-guide/rust-2024/cargo-resolver.html)

## Consequences

Clients can evolve independently of the operations they call. Each extra crate creates another API boundary and build unit. Introduce members for implemented responsibilities and review dependencies centrally.

## Evidence

The [root manifest](../../Cargo.toml), [lockfile](../../Cargo.lock), and [CI workflow](../../.github/workflows/ci.yml) record the workspace configuration and verification entry points.
