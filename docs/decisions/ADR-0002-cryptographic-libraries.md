# ADR 0002 — Cryptographic libraries

Status is accepted for the implemented symmetric adapter. Post-quantum, COSE codec, and age implementation selections remain open.

Use maintained implementations of published primitives and reviewed protocols. Keep dependencies behind the cryptographic adapter and document enabled Cargo features, target support, minimum Rust version, repository and provenance, advisories, licenses and transitive dependencies. Verify standard vectors on the selected versions and check the handling of errors, secret cleanup, and target-specific implementation constraints.

The symmetric adapter uses RustCrypto Argon2, AES-GCM, HKDF, SHA-2, AES-KW, and zeroize, with getrandom for OS randomness. Verify exact versions and features in the [dependency register](../progress/DEPENDENCY_REGISTER.md). AES-KW uses the checked buffered unwrap path for AES-KWP so a valid shorter plaintext is rejected before returning a key. [RustCrypto](https://github.com/RustCrypto) · [getrandom](https://github.com/rust-random/getrandom)

Record the security and license review, target checks, and verification results in the dependency register before adoption. Follow the repository's extension review instructions where applicable. Select hybrid protocols at the protocol level, using a supported implementation and verified identities. Keep raw primitive APIs out of application and storage callers.
