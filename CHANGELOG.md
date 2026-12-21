# Changelog

LorexisVault uses [Semantic Versioning](https://semver.org/). The workspace version is `0.0.0` during development. Record user-visible changes under Unreleased and move them into a versioned section when a release is approved.

## Unreleased

- Established the Rust workspace, `lvault` help and version commands, and contributor documentation.
- Documented architecture and foundation requirements for the first vault format and key lifecycle.
- Added cross-platform validation and a local CLI packaging rehearsal.
- Specified the v1 vault and recovery formats and added synthetic compatibility fixtures and framing checks.
- Added a local cryptographic adapter for Argon2id, AES-256-GCM, HKDF-SHA-256, AES-256-KW/KWP, and operating-system randomness. The sealing interface generates a fresh content key and IV for each invocation.
