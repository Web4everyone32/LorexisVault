# Dependency register

## Workspace dependencies

The workspace has ten local members. The counts in this paragraph cover the members before the desktop application, which is reviewed [below](#desktop-stack-review). `vault-agent-auth` has no dependencies, and `vault-agent-store` adds no registry package: it uses the locked `coset` for its CBOR encoding. The locked graph has 171 registry packages: 30 reviewed for `vault-crypto`, 16 added with `coset` for `vault-format`, and 125 added with `rusqlite` for `vault-storage` and `age` for `vault-recovery`. `vault-core` depends on the local format and crypto libraries and on the existing exact `zeroize` release, and has no `age` or SQLite dependency. The CLI remains dependency-free.

| Direct dependency | Version and enabled features | Purpose | Declared MSRV |
| --- | --- | --- | --- |
| [aes-gcm](https://docs.rs/crate/aes-gcm/0.11.1) | 0.11.1, `aes`, `alloc`, `zeroize` | A256GCM with a full tag and authenticated data | 1.85 |
| [aes-kw](https://docs.rs/crate/aes-kw/0.3.1) | 0.3.1, `zeroize` | Exact-length A256KW and AES-KWP | 1.85 |
| [argon2](https://docs.rs/crate/argon2/0.6.0) | 0.6.0, `zeroize` | Argon2id v19. The adapter owns and wipes the working blocks. | 1.85 |
| [getrandom](https://docs.rs/crate/getrandom/0.4.4) | 0.4.4, defaults disabled | OS-backed randomness | 1.85 |
| [hkdf](https://docs.rs/crate/hkdf/0.13.0) | 0.13.0, defaults disabled | HKDF extract and expand | 1.85 |
| [sha2](https://docs.rs/crate/sha2/0.11.3) | 0.11.3, `zeroize` | SHA-256 for HKDF | 1.88 |
| [zeroize](https://docs.rs/crate/zeroize/1.9.2) | 1.9.2, `alloc` | Wipe owned keys, plaintext, and temporary buffers | 1.85 |
| [coset](https://docs.rs/crate/coset/0.4.2) | 0.4.2, defaults disabled, used by `vault-format` and `vault-agent-store` | Standard COSE_Encrypt structures and RFC 9052 Enc_structure through the bounded `ciborium` decoder | 1.81 |

Default features are disabled on all direct dependencies. RustCrypto publishes the algorithm and zeroization crates. The Rust Random Project publishes getrandom. Every locked registry artifact offered an MIT or Apache-2.0 license selection consistent with [the policy](../../deny.toml). See [ADR 0002](../decisions/ADR-0002-cryptographic-libraries.md).

## Desktop stack review

Reviewed on 2026-12-22 for [ADR 0011](../decisions/ADR-0011-desktop-application.md).

| Direct dependency | Version and features | Purpose | Declared MSRV |
| --- | --- | --- | --- |
| [tauri](https://docs.rs/crate/tauri/2.13.1) | 2.13.1, defaults disabled, `wry`, `compression`, `common-controls-v6`, `x11` | Window, webview and command permissions | 1.92 |
| [tauri-build](https://docs.rs/crate/tauri-build/2.8.1) | 2.8.1, defaults disabled | Build-time configuration and command manifest | 1.92 |
| [serde](https://docs.rs/crate/serde/1.0.230) | 1.0.230, `derive` | Command arguments and results | 1.71 |
| [rfd](https://docs.rs/crate/rfd/0.18.0) | 0.18.0, defaults disabled, `gtk3` | Native file dialogs | 1.92 |
| [arboard](https://docs.rs/crate/arboard/3.7.0) | 3.7.0, defaults disabled, `wayland-data-control` | System clipboard, with the markers that ask history and sync to skip a value | 1.71 |
| [serde_json](https://docs.rs/crate/serde_json/1.0.157) | 1.0.157 | Settings file in `vault-app` | 1.71 |

- **Dialogs and clipboard**: these two bring 26 registry packages, mostly Wayland and X11 clients for Linux. `clipboard-win` and `error-code` are under BSL-1.0 and allowed by name in `deny.toml`. `rfd` uses GTK on Linux, without the portal's D-Bus packages.
- **Advisories**: `cargo audit --deny warnings` reported none beyond the accepted RUSTSEC-2026-0374. Both 2026 Tauri IPC advisories are fixed in this line.
- **Licenses**: five MPL-2.0 crates (`cssparser`, `cssparser-macros`, `dtoa-short`, `option-ext`, `selectors`) and `target-lexicon` (Apache-2.0 WITH LLVM-exception) are allowed by name in `deny.toml`. Their sources are used unmodified.
- **Build scripts**: 66 of the probe graph's new packages have one. A search of the larger scripts found commands that run only `rustc` or `git`, no network use, and writes only of generated build output. The small generated `-sys` scripts were sampled, not all read. `webview2-com-sys` links Microsoft's prebuilt WebView2 loader, which has no source in the package.
- **Network**: `reqwest` appears in the lockfile for mobile targets only. No HTTP client is in the Windows, Linux or macOS dependency tree.
- **Rejected**: `tauri-plugin-dialog` (needs Rust 1.94 and brings a file-system plugin) and `tauri-plugin-single-instance` (brings the unmaintained `zbus_names`, `zvariant` and `zvariant_derive`).

### Interface packages

`apps/desktop/package-lock.json` pins 282 packages with integrity hashes. `npm audit` reported no vulnerability. Every license is permissive, except build and test tools under MPL-2.0 (`lightningcss`, `axe-core`), and Inter under OFL-1.1. Install scripts are disabled; only `fsevents`, a macOS development helper, declares one. The bundled runtime packages are React, Radix UI, Zustand, Lucide, `clsx`, `tailwind-merge`, `class-variance-authority`, Inter and `@tauri-apps/api`. The shadcn components are copied into the repository. Its generator also added a package named `cn`, which was removed in favor of a local helper.

The Tauri bundler downloads NSIS, WiX and the WebView2 installer on the build machine. It checks hashes of the first two. The WebView2 installer comes from a Microsoft address without a pinned hash.

### Test and release tools

`tauri-driver` 2.2.0 is installed from crates.io in CI only, for the Linux end-to-end test. The workflows use three GitHub actions, pinned by commit: `upload-artifact` v7.0.2, `download-artifact` v8.0.2 and `attest-build-provenance` v4.2.2. The RPM is checked in a Fedora 44 container pinned by digest. None of these is part of the application.

## COSE codec review

`coset` 0.4.2 is Google's COSE library, released 2026-03-02 under Apache-2.0. It brings `ciborium` 0.2.2, `ciborium-io`, `ciborium-ll`, `half` 2.7.1, `crunchy` 0.2.4, `zerocopy` 0.8.66 with its derive crate, `serde` 1.0.230 with `serde_core` and `serde_derive`, `syn` 2.0.119 and 3.0.10, `proc-macro2` 1.0.107, `quote` 1.0.47, and `unicode-ident` 1.0.27. `cfg-if` was already locked. Licenses are Apache-2.0, MIT, BSD-2-Clause alternatives, and Unicode-3.0, all within [the policy](../../deny.toml). Declared MSRVs are at most 1.81, and `cargo +1.88` built and tested the integrated graph.

The 17 exact registry versions in the probe graph returned zero OSV advisory IDs, with 17 results for 17 queries. Five build scripts were read before compilation. `proc-macro2`, `quote`, `serde`, `serde_core`, and `zerocopy` only invoke the configured `rustc` for version or feature probes and emit `cfg` flags. `serde` and `serde_core` also write a generated module to `OUT_DIR`. Cargo verified each downloaded archive against the lockfile checksum in the process-local cache `target/phase3-review/registry`. The integrated lock SHA-256 is `29b9becea38428226d5c3ec8550eb46813746bdd7adc73270e183489e74e9b2f`.

The library does not enforce the v1 profile by itself. `vault-format` adds the object size bound, tag classification, byte-exact re-encoding, exact header and recipient checks, and manifest and record wrapper checks. Tests submit declared lengths of 2^32 - 1 and confirm a prompt error without allocation.

## age implementation review

The [recovery profile](../security/RECOVERY_MODEL.md) requires a maintained age implementation. `age` 0.13.0 (str4d/rage, MIT OR Apache-2.0, MSRV 1.87) resolves to 147 packages with default features disabled: 146 registry packages plus the probe crate. Compared with the current lockfile, 30 are shared and 116 would be new. Its non-optional dependencies include HPKE, ML-KEM, P-256, X25519, futures, and the `i18n-embed`, `fluent`, and `rust-embed` localization stack with several procedural macros. `age` 0.11.5 resolves to 130 packages and duplicates older RustCrypto releases. OSV returned zero advisory IDs for `age` 0.11.3 through 0.13.0 and `age-core` 0.13.0. Version 0.13.0 is recent, so an empty result provides little assurance. The maintainer approved 0.13.0 on 2026-12-22. See [ADR 0005](../decisions/ADR-0005-recovery-library.md) and the review below.

## Phase 4 dependency review

| Direct dependency | Version and enabled features | Purpose | Declared MSRV |
| --- | --- | --- | --- |
| [rusqlite](https://docs.rs/crate/rusqlite/0.44.0) | 0.44.0, defaults disabled, `bundled`, `backup`, `limits` | SQLite binding for `vault-storage`, bundling SQLite 3.55.0 through `libsqlite3-sys` 0.41.0 | 1.89 |
| [age](https://docs.rs/crate/age/0.13.0) | 0.13.0, defaults disabled | age v1 recovery packages in `vault-recovery` | 1.87 |

The lock delta against `a105042`'s parent has 125 new registry packages. A review script read every new `.crate` archive from the process-local cache `target/phase4-review/registry`. It compared its SHA-256 with the lockfile, read the packaged manifest for license, MSRV, build script, and procedural macro declarations, and queried OSV `/v1/querybatch` with each exact version. The machine-readable result is `target/phase4-review/phase4-dependency-report.json`, outside the tracked tree.

- Checksums: 125 of 125 matched.
- Licenses: 125 of 125 offer an alternative within [the policy](../../deny.toml). Packages offering only Unlicense, GPL-2.0, LGPL-2.1, or BSD-1-Clause as an alternative also offer MIT or Apache-2.0.
- Advisories: OSV returned 125 results. RUSTSEC-2026-0374 marks `basic-toml` 0.1.10 unmaintained; it is reached only from compile-time localization macros in `age` and is accepted in [ADR 0005](../decisions/ADR-0005-recovery-library.md). The earlier candidate `rusqlite` 0.40.2 was rejected because its `libsqlite3-sys` 0.38.2 is affected by RUSTSEC-2026-0459; see [ADR 0006](../decisions/ADR-0006-sqlite-binding.md).
- MSRV: only `rusqlite` declares more than Rust 1.88. `cargo +1.88 build -p age` passed. `vault-storage` and `vault-recovery` declare and are tested on Rust 1.89.
- Build scripts: `curve25519-dalek`, `mime_guess`, `num-traits`, `parking_lot_core`, `rustversion`, and both `thiserror` releases probe `rustc` or the target and write only under `OUT_DIR`. `libsqlite3-sys` copies pregenerated bindings into `OUT_DIR` and compiles the bundled SQLite source with `cc`, reading only target and SQLite tuning variables. The `rust-embed-impl`, `i18n-embed-impl`, and `i18n-embed-fl` procedural macros read files under `CARGO_MANIFEST_DIR`. No build script or macro reviewed opens network connections.
- Isolation: `cargo tree -p vault-core` contains neither `age` nor `rusqlite`.

The integrated lock SHA-256 at `a105042` is `db1109e1ba2078bee427d89a71692956073bdee933adaf58656084de1aa33b24`. This review covers integrity, licensing, declared metadata, build-time behavior, and known advisories. It is not an audit of the source.

## CLI passphrase input review

| Direct dependency | Version and features | Purpose | Declared MSRV |
| --- | --- | --- | --- |
| [rpassword](https://docs.rs/crate/rpassword/7.5.5) | 7.5.5, defaults | Reads a passphrase from the terminal without echo, for `lvault` | 1.85 |

It adds two registry packages, `rpassword` 7.5.5 and `rtoolbox` 0.0.6, both Apache-2.0 by Conrad Kleinespel, with lockfile checksums `1fa2c5d9…0464` and `9a1efe12…819d`. Neither has a build script or procedural macro. Their platform dependencies, `libc` 0.2 on Unix and `windows-sys` 0.61 on Windows, were already in the lockfile. OSV `/v1/querybatch` returned no advisories for either exact version on 2026-12-22. The CLI also takes the existing exact `zeroize` 1.9.2 to clear passphrase buffers.

## MCP SDK review

Reviewed on 2026-12-22 for the planned `lvault-mcp` binary ([ADR 0012](../decisions/ADR-0012-optimized-mcp.md)), a future phase. Selected, not in the lockfile. Review it again when that phase starts.

| Direct dependency | Version and features | Purpose | Declared MSRV |
| --- | --- | --- | --- |
| [rmcp](https://docs.rs/crate/rmcp/3.16.0) | 3.16.0, defaults disabled, `server`, `macros` | The official Rust MCP SDK (Apache-2.0). Implements revisions 2024-11-05 to 2026-07-28, output schemas, and structured content | 1.88 |
| tokio | defaults disabled, `rt`, `macros`, `io-std`; exact version set when added | Single-threaded runtime required by rmcp | Check when added |

In a scratch crate with this repository's `deny.toml`, 3.16.0 built on Rust 1.89 with `unsafe_code = "forbid"`, passed cargo-deny and cargo-audit, and answered both the 2026-07-28 `server/discover` flow and the older `initialize` flow over stdio. Release 3.17.0 was published on the review day, so 3.16.0 (17 December) is preferred until it has aged. The four RustSec advisories for rmcp are fixed by 3.9.0 and affect HTTP and OAuth code that these features leave out. For 3.17.0 the review counted 36 new lockfile entries, 11 procedural macro crates, and 14 build scripts, against 3 new entries for a hand-written protocol layer. The SDK was chosen because a hand-written layer would have to track two protocol lifecycles and a specification that is still changing. `rust-mcp-sdk` was rejected because it requires all tokio features.

Conditions for use:

- Only the `lvault-mcp` crate may depend on rmcp or tokio. Do not enable `transport-io`, which adds networking features to tokio.
- Install no `tracing` subscriber: at `trace` level rmcp logs whole requests and results. Test this.
- Mark the tool list as privately cacheable. rmcp's default is `public`, but the list depends on the agent identity.
- rmcp starts one task per request without a limit, and its input lines default to 16 MiB, so enforce concurrency, rate, time, and size limits in the server and set a smaller line cap.
- Reject unknown argument fields explicitly; serde ignores them by default.
- rmcp's build script sets `core.hooksPath` when it is built two levels below a repository that has a `.githooks` directory. That does not happen from the Cargo registry; do not vendor the crate that way.
- Re-review every version bump. rmcp had three major versions in 2026.

## Exact graph review

Before compilation, staged archives were compared to the recorded registry SHA-256 checksums and their normalized Cargo manifests were inspected for declared license, source, and MSRV. The review covered the 29-package base graph plus the one-package AES-KW delta. OSV returned no advisory IDs for the exact queried package versions, including RustSec data exposed through OSV. The three detected build scripts were read as source before build. The integrated lock matches the two reviewed inputs and all 30 staged checksums. Its SHA-256 is `42502e981110cb2e4f9de07a0e7c3305525e15ab9f8fb26def9f25d02ee5df7c`. [RustSec database](https://github.com/RustSec/advisory-db) · [OSV API](https://google.github.io/osv.dev/api/)

To repeat the review, extract registry names, versions, and checksums from `Cargo.lock`. Hash each fetched archive, inspect its normalized manifest and build script if any, and query the OSV `/v1/querybatch` API with the exact `crates.io` name and version. Compare response count with query count and record each advisory's disposition. Then compare the stabilized lockfile with the reviewed package tuples and build on supported targets. An empty advisory result covers known records returned by that query. It provides no independent source audit or proof of absence of defects.

## Development and release tooling

| Tool | State | Evidence and coverage |
| --- | --- | --- |
| Rust, Cargo, rustfmt, Clippy | Existing | Installation and lockfile checks are recorded in [test evidence](TEST_EVIDENCE.md). |
| GitHub Actions | Existing | The workflow uses Git and the runner's system tools. Hosted jobs for this local milestone await a separately authorized push. |
| cargo-audit and cargo-deny | Active | cargo-audit 0.23.0 and cargo-deny 0.22.3, installed from crates.io with `cargo install --locked`, and pinned to those versions in CI. On 2026-12-22 `cargo audit` scanned 177 lock entries and reported only RUSTSEC-2026-0374 (accepted, [ADR 0005](../decisions/ADR-0005-recovery-library.md)); `cargo deny --locked check` reported advisories, bans, licenses, and sources ok. Path dependencies between the unpublished workspace members are allowed without versions. |
| Dependabot | Active | [Weekly Cargo and GitHub Actions updates](../../.github/dependabot.yml). Each update is reviewed against this register before merging. |
| Python cryptography | Optional fixture check | Used the existing 49.0.0 installation to independently generate and verify the authenticated COSE vector. No Cargo or CI dependency was added. |
| Proptest | Deferred | Evaluate for a full parser, format encoder, or state transition with useful generated invariants. Structural fixtures and Rust known-answer tests run without it. |
