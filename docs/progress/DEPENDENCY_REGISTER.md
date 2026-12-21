# Dependency register

## Workspace dependencies

The workspace has four local members. The locked graph introduces 30 registry packages, including seven direct dependencies of `vault-crypto`. The other local members remain dependency-free.

| Direct dependency | Version and enabled features | Purpose | Declared MSRV |
| --- | --- | --- | --- |
| [aes-gcm](https://docs.rs/crate/aes-gcm/0.11.1) | 0.11.1, `aes`, `alloc`, `zeroize` | A256GCM with a full tag and authenticated data | 1.85 |
| [aes-kw](https://docs.rs/crate/aes-kw/0.3.1) | 0.3.1, `zeroize` | Exact-length A256KW and AES-KWP | 1.85 |
| [argon2](https://docs.rs/crate/argon2/0.6.0) | 0.6.0, `zeroize` | Argon2id v19. The adapter owns and wipes the working blocks. | 1.85 |
| [getrandom](https://docs.rs/crate/getrandom/0.4.4) | 0.4.4, defaults disabled | OS-backed randomness | 1.85 |
| [hkdf](https://docs.rs/crate/hkdf/0.13.0) | 0.13.0, defaults disabled | HKDF extract and expand | 1.85 |
| [sha2](https://docs.rs/crate/sha2/0.11.3) | 0.11.3, `zeroize` | SHA-256 for HKDF | 1.88 |
| [zeroize](https://docs.rs/crate/zeroize/1.9.2) | 1.9.2, `alloc` | Wipe owned keys, plaintext, and temporary buffers | 1.85 |

Default features are disabled on all direct dependencies. RustCrypto publishes the algorithm and zeroization crates. The Rust Random Project publishes getrandom. Every locked registry artifact offered an MIT or Apache-2.0 license selection consistent with [the policy](../../deny.toml). See [ADR 0002](../decisions/ADR-0002-cryptographic-libraries.md).

## Exact graph review

Before compilation, staged archives were compared to the recorded registry SHA-256 checksums and their normalized Cargo manifests were inspected for declared license, source, and MSRV. The review covered the 29-package base graph plus the one-package AES-KW delta. OSV returned no advisory IDs for the exact queried package versions, including RustSec data exposed through OSV. The three detected build scripts were read as source before build. The integrated lock matches the two reviewed inputs and all 30 staged checksums. Its SHA-256 is `42502e981110cb2e4f9de07a0e7c3305525e15ab9f8fb26def9f25d02ee5df7c`. [RustSec database](https://github.com/RustSec/advisory-db) · [OSV API](https://google.github.io/osv.dev/api/)

To repeat the review, extract registry names, versions, and checksums from `Cargo.lock`. Hash each fetched archive, inspect its normalized manifest and build script if any, and query the OSV `/v1/querybatch` API with the exact `crates.io` name and version. Compare response count with query count and record each advisory's disposition. Then compare the stabilized lockfile with the reviewed package tuples and build on supported targets. An empty advisory result covers known records returned by that query. It provides no independent source audit or proof of absence of defects.

## Development and release tooling

| Tool | State | Evidence and coverage |
| --- | --- | --- |
| Rust, Cargo, rustfmt, Clippy | Existing | Installation and lockfile checks are recorded in [test evidence](TEST_EVIDENCE.md). |
| GitHub Actions | Existing | The workflow uses Git and the runner's system tools. Hosted jobs for this local milestone await a separately authorized push. |
| cargo-audit and cargo-deny | Blocked | Neither Cargo subcommand is installed. SkillSpector identifies agent skill and MCP inputs and supports transitive inspection of npm artifacts. That coverage does not establish inspection of a Rust Cargo extension and its complete Cargo dependency graph. No staged-bundle scan or clean report is claimed. Tool activation awaits a maintainer decision. |
| Dependabot | Blocked | The GitHub-managed service cannot be staged as the exact hosted bundle with transitive dependencies for a SkillSpector scan. The example configuration is inert. Activation awaits a maintainer decision and remote authorization. |
| Python cryptography | Optional fixture check | Used the existing 49.0.0 installation to independently generate and verify the authenticated COSE vector. No Cargo or CI dependency was added. |
| Proptest | Deferred | Evaluate for a full parser, format encoder, or state transition with useful generated invariants. Structural fixtures and Rust known-answer tests run without it. |
