# ADR 0002 — Cryptographic libraries

> The libraries named here were replaced on 2026-12-30 by [ADR 0013](ADR-0013-python-and-qt.md). The requirements stay in force.

Status is accepted for the implemented symmetric adapter and the `coset` COSE codec. [ADR 0004](ADR-0004-post-quantum-protocols.md) records the post-quantum protocol for each use, [ADR 0005](ADR-0005-recovery-library.md) the age library, and [ADR 0006](ADR-0006-sqlite-binding.md) the SQLite binding. The ML-DSA implementation review remains pending.

Use maintained implementations of published primitives and reviewed protocols. Keep dependencies behind the cryptographic adapter and document enabled Cargo features, target support, minimum Rust version, repository and provenance, advisories, licenses and transitive dependencies. Verify standard vectors on the selected versions and check the handling of errors, secret cleanup, and target-specific implementation constraints.

The symmetric adapter uses RustCrypto Argon2, AES-GCM, HKDF, SHA-2, AES-KW, and zeroize, with getrandom for OS randomness. Verify exact versions and features in the [dependency register](../DEPENDENCIES.md). AES-KW uses the checked buffered unwrap path for AES-KWP so a valid shorter plaintext is rejected before returning a key. [RustCrypto](https://github.com/RustCrypto) · [getrandom](https://github.com/rust-random/getrandom)

The v1 COSE layer uses Google's `coset` with its `ciborium` CBOR decoder. `vault-format` applies the stricter v1 profile on top of the library, and `vault-core` connects the decoded fields to the adapter, so the format crate never receives a key. [coset](https://github.com/google/coset)

Record the security and license review, target checks, and verification results in the dependency register before adoption. Follow the repository's extension review instructions where applicable. Select hybrid protocols at the protocol level, using a supported implementation and verified identities. Keep raw primitive APIs out of application and storage callers.
