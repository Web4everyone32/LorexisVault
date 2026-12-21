# ADR 0002 — Cryptographic libraries

Status is accepted for selection criteria. Library versions and features remain open.

Use maintained implementations of published primitives and reviewed protocols. Keep dependencies behind the cryptographic adapter and document enabled Cargo features, target support, minimum Rust version, repository and provenance, advisories, licenses and transitive dependencies. Verify standard vectors on the selected versions and check the handling of errors, secret cleanup, and target-specific implementation constraints.

Evaluate RustCrypto's Argon2, AES-GCM, HKDF, and AES-KW implementations for local cryptography. Evaluate getrandom for OS randomness and zeroize for owned secret memory. Confirm the exact AES-KW package supports the selected wrapping variant. Evaluate RustCrypto ML-KEM and ML-DSA separately once the applicable integration and interoperability gates are known. These are candidates for review. [RustCrypto](https://github.com/RustCrypto) · [getrandom](https://github.com/rust-random/getrandom) · [zeroize](https://github.com/RustCrypto/utils/tree/master/zeroize)

Record the security and license review, target checks, and verification results in the dependency register before adoption. Follow the repository's extension review instructions where applicable. Select hybrid protocols at the protocol level, using a supported implementation and verified identities. Keep raw primitive APIs out of application and storage callers.
