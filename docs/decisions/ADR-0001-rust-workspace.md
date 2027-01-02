# ADR 0001 — Rust workspace

> Superseded on 2026-12-30 by [ADR 0013](ADR-0013-python-and-qt.md). The code is now a Python package.

**Status** Accepted and implemented in the repository scaffold.

## Context

The repository needs one toolchain and dependency resolution policy while keeping client interfaces separate from vault operations.

## Decision

Use a virtual Cargo workspace, Rust edition 2024, and resolver 3. Inherit package metadata and `unsafe_code = "forbid"` in each member. Commit `Cargo.lock` and use locked verification commands. Keep publishing disabled until distribution is approved. Begin with separate `lvault` and `vault-core` members.

The root manifest sets the minimum supported version, Rust 1.92.0 (previously 1.89.0 and 1.88.0); see [ADR 0011](ADR-0011-desktop-application.md). Resolver 3 can consider Rust version compatibility during dependency resolution. A separate CI invocation exercises the declared minimum. [Rust Edition Guide](https://doc.rust-lang.org/stable/edition-guide/rust-2024/cargo-resolver.html)

## Consequences

Clients can evolve independently of the operations they call. Each extra crate creates another API boundary and build unit. Introduce members for implemented responsibilities and review dependencies centrally.

## Evidence

The [root manifest](https://github.com/Web4everyone32/LorexisVault/blob/v0.1.0-alpha.1/Cargo.toml), [lockfile](https://github.com/Web4everyone32/LorexisVault/blob/v0.1.0-alpha.1/Cargo.lock), and [CI workflow](https://github.com/Web4everyone32/LorexisVault/blob/v0.1.0-alpha.1/.github/workflows/ci.yml) record the workspace configuration and verification entry points.
