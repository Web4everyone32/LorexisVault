# Dependency register

## Workspace dependencies

The workspace has four local members. The locked graph has 46 registry packages: the 30 reviewed for `vault-crypto`, and 16 added with `coset` for `vault-format`. `vault-core` depends on the two local libraries and on the existing exact `zeroize` release. The CLI remains dependency-free.

| Direct dependency | Version and enabled features | Purpose | Declared MSRV |
| --- | --- | --- | --- |
| [aes-gcm](https://docs.rs/crate/aes-gcm/0.11.1) | 0.11.1, `aes`, `alloc`, `zeroize` | A256GCM with a full tag and authenticated data | 1.85 |
| [aes-kw](https://docs.rs/crate/aes-kw/0.3.1) | 0.3.1, `zeroize` | Exact-length A256KW and AES-KWP | 1.85 |
| [argon2](https://docs.rs/crate/argon2/0.6.0) | 0.6.0, `zeroize` | Argon2id v19. The adapter owns and wipes the working blocks. | 1.85 |
| [getrandom](https://docs.rs/crate/getrandom/0.4.4) | 0.4.4, defaults disabled | OS-backed randomness | 1.85 |
| [hkdf](https://docs.rs/crate/hkdf/0.13.0) | 0.13.0, defaults disabled | HKDF extract and expand | 1.85 |
| [sha2](https://docs.rs/crate/sha2/0.11.3) | 0.11.3, `zeroize` | SHA-256 for HKDF | 1.88 |
| [zeroize](https://docs.rs/crate/zeroize/1.9.2) | 1.9.2, `alloc` | Wipe owned keys, plaintext, and temporary buffers | 1.85 |
| [coset](https://docs.rs/crate/coset/0.4.2) | 0.4.2, defaults disabled, used by `vault-format` | Standard COSE_Encrypt structures and RFC 9052 Enc_structure through the bounded `ciborium` decoder | 1.81 |

Default features are disabled on all direct dependencies. RustCrypto publishes the algorithm and zeroization crates. The Rust Random Project publishes getrandom. Every locked registry artifact offered an MIT or Apache-2.0 license selection consistent with [the policy](../../deny.toml). See [ADR 0002](../decisions/ADR-0002-cryptographic-libraries.md).

## COSE codec review

`coset` 0.4.2 is Google's COSE library, released 2026-03-02 under Apache-2.0. It brings `ciborium` 0.2.2, `ciborium-io`, `ciborium-ll`, `half` 2.7.1, `crunchy` 0.2.4, `zerocopy` 0.8.66 with its derive crate, `serde` 1.0.230 with `serde_core` and `serde_derive`, `syn` 2.0.119 and 3.0.10, `proc-macro2` 1.0.107, `quote` 1.0.47, and `unicode-ident` 1.0.27. `cfg-if` was already locked. Licenses are Apache-2.0, MIT, BSD-2-Clause alternatives, and Unicode-3.0, all within [the policy](../../deny.toml). Declared MSRVs are at most 1.81, and `cargo +1.88` built and tested the integrated graph.

The 17 exact registry versions in the probe graph returned zero OSV advisory IDs, with 17 results for 17 queries. Five build scripts were read before compilation. `proc-macro2`, `quote`, `serde`, `serde_core`, and `zerocopy` only invoke the configured `rustc` for version or feature probes and emit `cfg` flags. `serde` and `serde_core` also write a generated module to `OUT_DIR`. Cargo verified each downloaded archive against the lockfile checksum in the process-local cache `target/phase3-review/registry`. The integrated lock SHA-256 is `29b9becea38428226d5c3ec8550eb46813746bdd7adc73270e183489e74e9b2f`.

The library does not enforce the v1 profile by itself. `vault-format` adds the object size bound, tag classification, byte-exact re-encoding, exact header and recipient checks, and manifest and record wrapper checks. Tests submit declared lengths of 2^32 - 1 and confirm a prompt error without allocation.

## age implementation review (pending)

The [recovery profile](../security/RECOVERY_MODEL.md) requires a maintained age implementation. `age` 0.13.0 (str4d/rage, MIT OR Apache-2.0, MSRV 1.87) resolves to 147 packages with default features disabled: 146 registry packages plus the probe crate. Compared with the current lockfile, 30 are shared and 116 would be new. Its non-optional dependencies include HPKE, ML-KEM, P-256, X25519, futures, and the `i18n-embed`, `fluent`, and `rust-embed` localization stack with several procedural macros. `age` 0.11.5 resolves to 130 packages and duplicates older RustCrypto releases. OSV returned zero advisory IDs for `age` 0.11.3 through 0.13.0 and `age-core` 0.13.0. Version 0.13.0 is recent, so an empty result provides little assurance. Neither is integrated. See [pending authorization](AUTHORIZATION.md) for the decision.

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
