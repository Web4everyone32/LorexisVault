# Decision log

| Decision | Record |
| --- | --- |
| Use a two-member Rust workspace with shared metadata and forbidden unsafe project code | [ADR 0001](../decisions/ADR-0001-rust-workspace.md) |
| Select maintained libraries by provenance, platform support, advisory history, and functional verification | [ADR 0002](../decisions/ADR-0002-cryptographic-libraries.md) |
| Plan SQLite as a container for separately encrypted records | [ADR 0003](../decisions/ADR-0003-local-storage.md) |
| Use stable Rust in development and declare Rust 1.88.0 as the minimum | [Workspace manifest](../../Cargo.toml) and [test evidence](TEST_EVIDENCE.md) |
| Keep package publishing disabled and rehearse CLI distribution before enabling release permissions | [Release guide](../RELEASING.md) |
| Use the v1 SQLite schema with a standard COSE encrypted object profile and a standalone age v1 recovery package | [Vault format](../security/VAULT_FORMAT.md) · [Recovery package](../security/RECOVERY_MODEL.md) |
| Keep the cryptographic adapter independent of nonce issuance and persistent formats | [Cryptographic architecture](../security/CRYPTOGRAPHY.md) |
| Use `coset` for COSE structures and enforce the stricter v1 profile in `vault-format` | [ADR 0002](../decisions/ADR-0002-cryptographic-libraries.md) · [Dependency register](DEPENDENCY_REGISTER.md#cose-codec-review) |
| Model lifecycle transitions as staged, immutable row sets until storage provides durable atomic commit | [Vault state](../../crates/vault-core/src/vault.rs) · [Vault format](../security/VAULT_FORMAT.md) |
| Hold the age implementation pending a maintainer decision and check the recovery header without a dependency | [Pending authorization](AUTHORIZATION.md) · [Recovery package](../security/RECOVERY_MODEL.md) |
| Revise the X25519 + ML-KEM-1024 requirement: age `mlkem768x25519` for recipient files, RFC 10024 groups for TLS, ML-DSA-87 for signatures, no custom hybrids | [ADR 0004](../decisions/ADR-0004-post-quantum-protocols.md) |
| Use `age` 0.13.0 only in `vault-recovery` | [ADR 0005](../decisions/ADR-0005-recovery-library.md) |
| Use `rusqlite` 0.44.0 with bundled SQLite 3.55.0 and Rust 1.89 for storage and recovery | [ADR 0006](../decisions/ADR-0006-sqlite-binding.md) |
| Raise the workspace MSRV to Rust 1.89, replacing the interim 1.88/1.89 split, because the CLI depends on storage | [ADR 0006](../decisions/ADR-0006-sqlite-binding.md) |
| Keep agent authorization state in its own sealed SQLite file, one locked transaction per operation, under a subkey of the vault key | [ADR 0010](../decisions/ADR-0010-agent-state-store.md) |
| Make LorexisVault desktop first on Tauri 2 and React, keep the CLI as the developer interface, and raise the minimum to Rust 1.92 | [ADR 0011](../decisions/ADR-0011-desktop-application.md) |
