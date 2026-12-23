# Test evidence

## Baseline

At `11d5d65` on Windows, stable Rust passed formatting, strict Clippy, a locked build, the Cargo test command with zero tests, and documentation generation. GitHub's initial scaffold run also passed on Linux, macOS, and Windows. That hosted run predates the changes below. [Baseline workflow run](https://github.com/Web4everyone32/LorexisVault/actions/runs/50882469226)

## Initial engineering milestone

| Check | Outcome | Evidence |
| --- | --- | --- |
| `cargo +stable fmt --all -- --check` | PASSED | Workspace formatting on Windows. |
| `cargo +stable clippy --workspace --all-targets --locked --offline -- -D warnings` | PASSED | Strict Clippy on Windows. |
| `cargo +stable build --workspace --locked --offline` | PASSED | Both workspace members built on Windows. |
| `cargo +stable test --workspace --locked --offline` | PASSED | Nine tests on Windows with Rust 1.100.1. Five CLI integration tests and four core unit tests passed. Zero doctests. |
| `cargo +1.88 build --workspace --locked --offline` and `cargo +1.88 test --workspace --locked --offline` | PASSED | Windows MSRV 1.88.0 built and passed the same nine tests. |
| `cargo +stable doc --workspace --no-deps --locked --offline` | PASSED | Documentation generated on Windows. |
| `scripts/release-dry-run.ps1 -ExpectedTag v0.0.0` | PASSED | Built an offline native Windows ZIP, checked extracted file hashes and help and version output, and independently verified the archive checksum. Rejected the mismatched tag `v9.9.9`. |
| `git diff --check`, TOML and YAML parsing, Markdown links, and checklist totals | PASSED | Static consistency checks on the local changes. |
| `cargo +stable tree --workspace --locked --offline --edges all` | PASSED | Two local packages and zero third-party Cargo dependencies. |
| `cargo audit` and `cargo deny check` | BLOCKED | Cargo reported that both subcommands were unavailable. Config syntax was checked as TOML. Runtime policy and advisory checks remain unverified. |
| New hosted CI, Unix-only CLI test, Linux and macOS archives | NOT RUN | An authorized push and dispatch are needed for hosted runs. The existing local Ubuntu distributions checked did not supply Rust or PowerShell. |
| Cryptographic vectors, vault reopens, migration, restore, and signed publication | NOT APPLICABLE | The implementation has no cryptographic backend or vault file format, and no release was attempted. |

CLI tests use synthetic inputs for default help, short and long flags, excess input, input redaction, and non-UTF-8 arguments on Unix. Core tests verify the initial generation, zero rejection, monotonic increment, and overflow rejection. The independently assigned reviewer repeated Windows formatting, Clippy, and test checks and found two packaging issues. The archive now includes a download-specific README, and tag validation checks every workspace member.

## Format and cryptography milestone

The starting local commits were `82b2d2a` and `5f671de`. Commands using `--offline` used the verified package cache under `target/phase2-review/registry` as their process-local Cargo home.

| Check | Outcome | Evidence |
| --- | --- | --- |
| Stable workspace formatting, strict Clippy, locked offline build, test, and docs | PASSED | Windows Rust 1.100.1. All 32 Rust tests passed. Five CLI integration tests, four core tests, eight format preflight tests, and 15 crypto tests. Zero doctests. |
| Rust 1.88.0 workspace build and tests, locked and offline | PASSED | All 32 tests passed on Windows. The Unix-only CLI argument test is excluded on Windows. |
| `python crates/vault-format/tests/sqlite_schema.py` | PASSED | Six independent SQLite tests passed on Windows and again in the installed Ubuntu WSL distribution. |
| `python crates/vault-format/tests/cose_fixture.py` | PASSED | The independent Python cryptography vector reproduced both objects, validated slot unwrap, and rejected changed AAD. A separate reviewer independently decoded the fixture and verified content-key unwrap, decrypted manifest and record, record digest, and rejection of changed tags and wrapped keys. |
| Windows native release rehearsal | PASSED | Ran the 32-test suite and built the ZIP at development tag `v0.0.0`. The extracted executable passed help/version checks, the checksum was independently verified, and tag `v9.9.9` was rejected. SHA-256 of the verified archive was `96db736de98d6384db3257e73f6c475454650224590df87e57506143e0d2cb17`. |
| Cross-platform release configuration | PASSED for available checks | Workflow YAML, Bash, and PowerShell syntax passed. GNU tar on Ubuntu WSL and BSD tar on Windows passed tests on synthetic archive contents. The GNU tar check verified executable mode. Full native Linux and macOS archive runs are pending. |
| Exact dependency evidence | PASSED | The integrated lock and 30 staged registry checksums matched the reviewed graphs. License alternatives and declared MSRVs were checked. OSV returned zero advisory IDs for the exact versions. [Dependency evidence](DEPENDENCY_REGISTER.md) |
| Hosted CI, hosted release rehearsal, and Unix-only Rust test | NOT RUN | Hosted validation is prepared and awaits an authorized push and dispatch. [Pending authorization](AUTHORIZATION.md) |
| `cargo audit`, `cargo deny check`, and Dependabot | BLOCKED | No approved complete extension coverage for these tools or the hosted service. The static dependency review above did not install or activate them. |
| Production COSE and age interoperability, vault unlock, and recovery | NOT RUN | Await the production codecs and authenticated storage path. SQLite and age header fixtures exercise structural checks. |

Independent review aligned the SQL KWP slot to exactly 40 bytes and the passphrase-change requirement to atomic re-encryption of the manifest alongside the slot. It also verified the final public seal/open API and the exact-length check that rejects valid but shorter wrapped KWP payloads.

## COSE codec and lifecycle milestone

The starting checkout was clean on `main` at `0c1c348`, six commits ahead of `origin/main`. The 32-test baseline, formatting, strict Clippy, and the Python fixture checks were reproduced before editing. Commands using `--offline` used the process-local Cargo home `target/phase3-review/registry`, a copy of the earlier cache plus the 16 `coset` packages. Platform: Windows 11, Rust 1.100.1 stable and Rust 1.88.0, Python 3.11 with cryptography 49.0.0 and SQLite 3.45.1.

| Check | Outcome | Evidence |
| --- | --- | --- |
| `cargo +stable fmt --all -- --check` | PASSED | Workspace formatting. |
| `cargo +stable clippy --workspace --all-targets --locked --offline -- -D warnings` | PASSED | Strict Clippy. The same command with `+1.88` also passed. |
| `cargo +stable build --workspace --locked --offline` | PASSED | All four members. |
| `cargo +stable test --workspace --locked --offline` | PASSED | 73 tests: 5 CLI, 4 core unit, 4 core interoperability, 14 core lifecycle, 16 crypto, 3 format unit, 14 COSE codec, 8 framing, and 5 recovery header tests. Zero doctests. |
| `cargo +1.88 test --workspace --locked --offline` | PASSED | The same 73 tests. The Unix-only CLI argument test is excluded on Windows. |
| `cargo +stable doc --workspace --no-deps --locked --offline` and `git diff --check` | PASSED | Documentation generated without warnings. |
| `python crates/vault-format/tests/cose_fixture.py` | PASSED | The independent COSE vector is unchanged. Rust reproduces its contexts and encodings, derives and unwraps its slot, opens both objects, and unlocks it end to end. |
| `python crates/vault-format/tests/cose_fixture.py --verify-rust target/tmp/rust-v1-vault.json` | PASSED | Python independently derived the slot key, unwrapped the vault key, opened the manifest and record of a Rust-written vault, matched the record digest, and rejected the record under the manifest context. |
| `python crates/vault-format/tests/age_fixture.py` | PASSED | The synthetic age package matched its deterministic build, decrypted to the SQLite fixture, and its wrong passphrase, header, MAC, payload, and truncation changes were rejected. This is the generator checking itself. |
| `python crates/vault-format/tests/sqlite_schema.py` | PASSED | Six SQLite tests on Windows. |
| Rust age decryption of the synthetic package | BLOCKED | Awaits the age implementation decision. |
| `scripts/release-dry-run.ps1 -ExpectedTag v0.0.0` | BLOCKED | The script requires PowerShell 7, which is not installed in this environment. Windows PowerShell 5.1 refused it. |
| SQLite read and write, durable commit, interrupted writes | NOT APPLICABLE | No storage layer exists yet. Lifecycle tests show that failures return errors and that input snapshots stay usable. |
| Hosted CI and Linux or macOS builds | NOT RUN | Await an authorized push. The workflow runs the Rust checks and `sqlite_schema.py`. The COSE and age Python checks need the `cryptography` package and are not wired into CI, so they ran only locally. |

Before decoding, `decode_object` checks the fixed v1 byte layout, so only the ciphertext length varies. A full 16 MiB object with a recipients array of about 16 million items is rejected promptly. `decode_manifest` checks the declared entry count and the exact 61-byte entry length before decoding. Negative coverage in the codec tests includes unknown and non-minimal tags, untagged input, A128GCM and A128KW, extra protected and unprotected labels, short IVs, detached and short ciphertext, zero or two recipients, a wrong wrapped key length, recipient key IDs, a recipient header encoded as an empty map, non-minimal and indefinite lengths, duplicate labels, trailing data, truncation, oversize input, declared lengths of 2^32 - 1, unsorted or duplicate manifest entries, zero identifiers and generations, and unknown wrapper versions. Lifecycle tests cover wrong passphrases and altered salt, parameters, wrapped key, manifest, and vault identifier, all reported alike as `UnlockFailed`. They also cover structural errors before derivation, missing, extra, renamed, swapped, altered, and cross-vault records, single-record rollback, row order independence, stale snapshot conflicts, fresh content keys on identical updates, passphrase change with a partially committed slot, rotation to generation 2, mixed-generation rows, and the accepted whole-snapshot replay limitation.

### Independent review

A separate read-only reviewer examined the codec, recovery preflight, lifecycle, and their tests against the specifications. It reran 52 format and core tests, all passing, and reported no high or medium findings.

| Finding | Disposition |
| --- | --- |
| Low: `put_record` accepted caller-chosen identifiers for new records | Fixed. `put_record` replaces existing records only, and `insert_record` is the sole creation path with CSPRNG identifiers. A test covers `RecordNotFound`. |
| Low: key duplication left a by-value stack copy | Fixed. `SecretKey::duplicate` copies directly into a new wiped buffer. |
| Low: unlock documentation overstated error indistinguishability | Fixed. Out-of-bounds or malformed public data returns a format error before derivation. In-bounds alterations and wrong passphrases return `UnlockFailed`. |
| Informational: manifest entries could expand into many decoded values after authentication | Fixed. Each 61-byte entry template is checked before decoding, with a test. |
| Informational: about three transient copies of an object up to 16 MiB before derivation | Accepted as bounded defense in depth. |
| Informational: every operation hashes every row | Accepted for now. Revisit with the storage layer. |
| Informational: a tampered manifest costs one AES-GCM pass more than a wrong passphrase | Accepted. Only observable by a holder of the correct passphrase. |

After these fixes, formatting, strict Clippy on stable and Rust 1.88, documentation, `git diff --check`, all 73 tests on both toolchains, and both COSE Python checks passed again.

## Storage and recovery milestone

Integrated on `main` (pull request 1) on 2026-12-22, Windows 11, stable Rust 1.100.1, with the process-local Cargo home `target/phase4-review/registry` and `--offline`.

| Check | Outcome | Evidence |
| --- | --- | --- |
| `cargo +stable fmt --all -- --check` | PASSED | Workspace |
| `cargo +stable clippy --workspace --all-targets --locked --offline -- -D warnings` | PASSED | Workspace |
| `cargo +stable test --workspace --locked --offline` | PASSED | 111 passed, 1 ignored (the 1 GiB recovery input test, run in release), 0 failed; 1 m 34 s |
| `cargo +stable test -p vault-recovery --release --test package -- --ignored` | PASSED | Run by the recovery implementer on Windows; 1 GiB input refused in 1.74 s |
| `cargo +1.88 test --workspace --exclude vault-storage --exclude vault-recovery --locked --offline` | PASSED | 74 passed |
| `cargo +1.89 test -p vault-storage -p vault-recovery --locked --offline` | PASSED | 37 passed |
| `RUSTDOCFLAGS="-D warnings" cargo +stable doc --workspace --no-deps --locked --offline` | PASSED | Workspace |
| `cose_fixture.py`, `cose_fixture.py --verify-rust`, `age_fixture.py`, `age_fixture.py --verify-rust target/tmp/rust-recovery.age`, `sqlite_schema.py` | PASSED | Python 3.11.9 with cryptography 49.0.0 |
| `cargo audit` (0.23.0) | PASSED | 177 lock entries; only RUSTSEC-2026-0374, accepted in ADR 0005 |
| `cargo deny --locked check` (0.22.3) | PASSED | advisories, bans, licenses, sources ok |
| `scripts/release-dry-run.ps1 -ExpectedTag v0.0.0 -Offline` under Windows PowerShell 5.1 | PASSED | Run by the CI subagent at `a105042`: `lvault-0.0.0-x86_64-pc-windows-msvc.zip`, SHA-256 `8fcece5ddecf745193f50413ec443cb41984eea6071074ed3e852be019b8f2fa`; `v9.9.9` rejected |
| `git diff --check` | PASSED | |
| Hosted CI on Linux, Windows, and macOS | PASSED | [Pull request 1 run](https://github.com/Web4everyone32/LorexisVault/actions/runs/50926894414) at `88eae91` |
| Publishing on FAT32 or exFAT volumes, rollback detection | NOT RUN | The copy fallback is implemented and unit-tested; no real FAT or exFAT volume was tested, and freshness checks are not implemented |

Storage tests cover persistence of passphrase changes and rotation, compare-and-swap conflicts with two stores and four threads, a held write lock reported as busy, an aborted writer process recovered from its hot journal, schema deviations through both open paths, corrupt files, and absence of a plaintext marker and passphrase in the database and sidecars. Recovery tests cover the Python package, chunk-boundary round trips, wrong passphrases, altered salt, MAC, nonce, and payload, truncation at a chunk boundary, unsupported headers rejected before derivation in under a second, binding of the stream to the preflighted prefix and length, and passphrase validation without normalization.

## CLI, export, and restore milestone

Pull request 2, 2026-12-22, Windows 11, stable Rust 1.100.1.

| Check | Outcome | Evidence |
| --- | --- | --- |
| `cargo +stable clippy --workspace --all-targets --locked -- -D warnings` | PASSED | Workspace at `6216e48` |
| `cargo +stable test --workspace --locked --no-fail-fast` | PASSED | 191 passed, 0 failed, 2 ignored (the two 1 GiB tests) |
| `cargo +stable test -p vault-storage --release --locked --test lifecycle -- --ignored` | PASSED | A commit past 1 GiB is refused with `TooLarge`, base unchanged, 11.65 s; CI runs it on Linux |
| Hosted release dry run | PASSED | [Run 50931229239](https://github.com/Web4everyone32/LorexisVault/actions/runs/50931229239): macOS, Ubuntu, and Windows under PowerShell 7 and 5.1 |
| Independent review (AI subagent, not an external audit) | PASSED after fixes | Storage, transfer, and CLI. Fixed: sidecar-named destinations including Windows trailing dots and spaces, the 1 GiB bound, stray sidecar reporting, schema root pages, late profile validation, timing-based tests, terminal escapes in `get --field` and invisible format characters, cleanup while busy, decode error mapping, and id-prefix shadowing. Deferred items are in [known issues](KNOWN_ISSUES.md) |
| Interactive terminal prompts | NOT RUN | Only the `--passphrase-stdin` path is tested |
| Interrupted restore | NOT RUN | No crash-injection test for restore yet |

## Priority 1 milestone

Pull request 3, 2026-12-22, Windows 11, stable Rust 1.100.1.

| Check | Outcome | Evidence |
| --- | --- | --- |
| `cargo +stable clippy --workspace --all-targets --locked -- -D warnings` | PASSED | Workspace |
| `cargo +stable test --workspace --locked --no-fail-fast` | PASSED | 315 passed, 0 failed, 2 ignored (the two 1 GiB tests), run binary by binary, four at a time |
| Interrupted export and restore (`vault-recovery/tests/interrupted.rs`) | PASSED | Child processes abort restore at four stages and export at five; the package or source vault is unchanged and leftovers are detected and removable |
| Multi-vault isolation (`vault-storage/tests/isolation.rs`) | PASSED | Rows, slots, and manifests from another vault fail authentication; separate files do not interfere |
| Per-entry content keys (`vault-storage/tests/keys.rs`) | PASSED | Distinct wrapped content keys per record and per write; swapped recipients fail |
| Windows ACL inheritance (`vault-storage/tests/permissions.rs`) | PASSED | Vault, linked backup, and copied backup carry the directory's ACL exactly; a user-only directory gives a private vault |
| Entry encoding v2 | PASSED | 43 integration tests plus unit tests; an independent AI review fuzzed 13,293 mutants and found none decoding non-canonically |
| Pseudo-terminal prompt tests, bash and zsh completion parsing | PASSED on Linux and macOS | [Run 51086759890](https://github.com/Web4everyone32/LorexisVault/actions/runs/51086759890) at `9b45f22`, read from the job logs. 319 tests passed on Linux, 316 on macOS, and 315 on Windows. Windows console and fish NOT RUN |
| Reference `age` binary decrypting a Rust package | PASSED on Linux and macOS | age v1.2.1, [run 51089118016](https://github.com/Web4everyone32/LorexisVault/actions/runs/51089118016) at `e119191`. All five CI jobs passed |
| Unix-only storage and recovery paths (inode check, read-only directory, symlink refusal) | PASSED on Linux and macOS | The same CI run; NOT RUN locally |

AI reviews of the entry encoding and the CLI are recorded here as development reviews. They are not external security audits.

## Agent authorization engine

Validated the integration of `agent-auth-engine` at `91c5d6b` on Windows with stable Rust 1.100.1 and Rust 1.89.

| Check | Outcome | Evidence |
| --- | --- | --- |
| Stable formatting, strict workspace Clippy, locked offline build and documentation | PASSED | All workspace members. |
| `cargo +stable test --workspace --locked --offline --no-fail-fast` | PASSED | 424 passed, 0 failed, 2 existing 1 GiB tests ignored on Windows. |
| `cargo +1.89 test -p vault-agent-auth --locked --offline` | PASSED | 109 tests, including authorization decisions, approvals, calls, state restore, and retagging. |
| Independent development review | PASSED after fixes | Clock reset can preserve future grants across restore without making them active early. The kill switch and clock reset interrupt live calls even when the persisted counter is saturated. Both fixes passed the seven targeted state tests. |
| Dependency review | NOT APPLICABLE | No dependencies or lockfile changes in this integration. |

The library tests exercise decisions and in-memory state. Server transport, durable shared state, result filtering, audit logging, and cross-process enforcement require separate validation.

## Agent state store

Branch `feat/agent-state-store`, 2026-12-22, Windows 11, stable Rust 1.100.1 and Rust 1.89.

| Check | Outcome | Evidence |
| --- | --- | --- |
| `cargo +stable fmt --all -- --check`, `git diff --check` | PASSED | Workspace |
| `cargo +stable clippy --workspace --all-targets --locked --offline -- -D warnings` | PASSED | Workspace |
| Workspace tests, `--locked --offline --no-fail-fast`, run as five package groups | PASSED | 470 passed, 0 failed, 2 ignored (the two 1 GiB tests) |
| `cargo +1.89 test -p vault-agent-auth -p vault-agent-store -p vault-storage --locked --offline` | PASSED | 205 passed, 1 ignored |
| `RUSTDOCFLAGS="-D warnings" cargo +stable doc --workspace --no-deps --locked --offline` | PASSED | Workspace |
| `cargo deny --locked check`, `cargo audit` with the accepted RUSTSEC-2026-0374 | PASSED | No new registry package |
| Several processes on one state (`vault-agent-store/tests/processes.rs`) | PASSED on Windows | Six processes racing: a use limit of 17, a rate limit of 11, a concurrency limit of 5, and one approval are met exactly. Kill switch, disable request, and revocation stop a call in another process. A dead process frees its slot when its lease ends |
| Disabling agents while six processes flood the lock | PASSED on Windows | 20 to 111 ms in three runs |
| Interrupted write of the state file (`vault-storage/tests/agent_state.rs`) | PASSED on Windows | A child aborts with a hot journal; the old row is restored |
| Independent development review (AI subagent, not an external audit) | PASSED after fixes | No uncommitted allow and no lost disable request found. Fixed: a full state could not be emptied, commits were not flushed with their directory, a flood test depended on disk speed, and records in another order were accepted. The fixes were not reviewed again |
| Power loss after a commit | NOT RUN | The flush settings are tested, not their effect |
| Linux and macOS | NOT RUN locally | See the pull request's hosted checks |

## Desktop application

Branch `feat/desktop-foundation`, 2026-12-23, Windows 11 and hosted runners.

| Check | Outcome | Evidence |
| --- | --- | --- |
| Workspace formatting and strict Clippy | PASSED | Windows, `503b91e` |
| Workspace tests, `--locked --no-fail-fast` | PASSED | Windows, `503b91e`: 593 passed, 0 failed, 3 ignored |
| Interface: Biome, type check, 214 component tests, production build | PASSED | Windows, `46b6f65` |
| End-to-end test of the built application on Linux | PASSED | Ubuntu 22.04, 20 steps with native dialogs, the clipboard, backup and restore, three times in a row: [run 51196010122](https://github.com/Web4everyone32/LorexisVault/actions/runs/51196010122). It drives a separate build with the private page context off, because the packaged application refuses automation |
| End-to-end test of the built application on Windows | PASSED | The same 20 steps on three fresh hosted machines: [run 51201883303](https://github.com/Web4everyone32/LorexisVault/actions/runs/51201883303). Earlier runs failed because the test answered file dialogs unreliably; it now waits until the path has stayed in the name box |
| Secrets in the page after locking, and in files the application writes | PASSED | Steps of the end-to-end test, with synthetic values |
| Accessibility rules (axe-core) in both themes | PASSED | Welcome, create and workspace pages. No screen reader was used |
| Independent development review (AI subagents, not an external audit) | PASSED after fixes | No critical or high finding is open. One release blocker, missing license notices, was fixed; the AppImage is withheld because its notices are incomplete. The recheck at `b6e2f80` left five low items; their fixes were reviewed at `c41dbe5`, and the low items from that review were fixed and tested but not reviewed again |
| Third-party notices match the lockfiles | PASSED | `node scripts/desktop-notices.mjs --check`: 290 crates, 83 npm packages for Windows and Linux at `a26dd92` |
| Installing on Windows offline without WebView2 | NOT RUN | Hosted machines already have WebView2 |
| Release workflow without publishing | PASSED | [Run 51232212028](https://github.com/Web4everyone32/LorexisVault/actions/runs/51232212028) at `28ee78a`: EXE and MSI on Windows Server 2025 (19 steps in the installed application), DMG on macOS 15 Intel and macOS 26 Apple silicon, DEB on Ubuntu 22.04 and 26.04, RPM on Fedora 44, and the withheld AppImage. Checksums verified after download |
| All CI jobs on `main` | PASSED | [Run 51232142238](https://github.com/Web4everyone32/LorexisVault/actions/runs/51232142238) at `2012686`, after two attempts found no macOS machine |
| Workspace tests after macOS was removed, `--locked --no-fail-fast` | PASSED | Windows, `99c4609`: 597 passed, 0 failed, 3 ignored. Interface: 218 passed |
| All CI jobs on `main` for v0.1.0-alpha.1 | PASSED | [Run 51252368008](https://github.com/Web4everyone32/LorexisVault/actions/runs/51252368008) at `0fb1966`: 8 of 8 on Windows and Linux |
| Release workflow for the tag v0.1.0-alpha.1 | PASSED | [Run 51254381782](https://github.com/Web4everyone32/LorexisVault/actions/runs/51254381782): EXE and MSI on Windows Server 2025, DEB on Ubuntu 22.04 and 26.04, RPM on Fedora 44, and the withheld AppImage |
| Draft files before publishing | PASSED | All five match `SHA256SUMS` and have a valid attestation for the tag and commit. The SBOM lists 487 components |
| Public downloads, without signing in | PASSED | All five files downloaded after publishing match `SHA256SUMS` |
