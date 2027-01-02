# ADR 0005 — age library for recovery packages

> The library was replaced on 2026-12-30 by [ADR 0013](ADR-0013-python-and-qt.md). The recovery profile is unchanged.

**Status** Accepted by the maintainer on 2026-12-22, after the verification below. Implemented in `crates/vault-recovery`.

## Context

The [v1 recovery profile](../security/RECOVERY_MODEL.md) is binary age v1 with one scrypt stanza. The project requires a maintained implementation of the published format. `age` 0.13.0 by the rage project is the maintained Rust implementation. With default features disabled it brings 146 registry packages, 116 of them new to the lockfile at the time of review. Its non-optional dependencies include HPKE, ML-KEM, X-Wing, P-256, X25519, futures, and the `i18n-embed`, `fluent`, and `rust-embed` localization stack.

## Decision

Use `age` 0.13.0 with default features disabled, only in `vault-recovery`. `vault-core`, `vault-crypto`, and `vault-format` must not depend on it. `vault-recovery` runs `vault_format::preflight_recovery_header` before handing any input to the library, so the exact one-stanza scrypt profile and size bounds are enforced before derivation. The `armor`, `async`, `cli-common`, `plugin`, `ssh`, `unstable`, and `web-sys` features stay disabled.

## Verification

- Every new archive matched its lockfile SHA-256. Every package offers a license alternative within [the policy](https://github.com/Web4everyone32/LorexisVault/blob/v0.1.0-alpha.1/deny.toml). OSV returned 125 results for the 125 new exact versions. [Dependency register](https://github.com/Web4everyone32/LorexisVault/blob/v0.1.0-alpha.1/docs/DEPENDENCIES.md#storage-and-recovery-review)
- The only advisory is RUSTSEC-2026-0374, an unmaintained notice for `basic-toml` 0.1.10. It is reached only through the `i18n-embed-fl` and `i18n-embed-impl` procedural macros, which parse age's own localization configuration at compile time. No vault data reaches it. The notice is accepted and recorded for re-review when age updates its localization stack.
- `cargo +1.88 build -p age --locked --offline` passed. The workspace requires Rust 1.89 for `vault-storage` ([ADR 0006](ADR-0006-sqlite-binding.md)).
- The cross-implementation check decrypts the synthetic package written by an independent Python implementation of the age specification, and the Python checker decrypts packages written by the Rust library.

## Consequences

The recovery crate's compile graph is several times larger than the core graph and includes compile-time file reads by procedural macros. Updates to `age` require a repeat of the exact graph review. Recovery remains usable offline. Post-quantum recipients in the same library are evaluated separately under [ADR 0004](ADR-0004-post-quantum-protocols.md) and are not part of the v1 recovery profile.
