# ADR 0008 — Desktop GUI toolkit for the v0.1.0 MVP

**Status** Superseded on 2026-12-22 by [ADR 0011](ADR-0011-desktop-application.md): the maintainer chose Tauri 2. The comparison and measurements below are kept as background.

## Context

Phase 10 ships the first desktop application for Windows, macOS, and Linux. [ROADMAP.md](../../ROADMAP.md) currently lists "Tauri 2, React, TypeScript, Tailwind CSS" as the proposed desktop stack, and Phase 10 begins with "Build a Tauri shell". That row was a proposal and was never reviewed against the dependency rules in [the contribution guide](../../CONTRIBUTING.md#dependencies). This ADR does that review and compares Tauri 2 with four Rust-native alternatives.

Constraints:

- Workspace MSRV is Rust 1.89, and every member uses it ([ADR 0006](ADR-0006-sqlite-binding.md) rejected split MSRVs). The workspace uses `resolver = "3"`, so Cargo picks the newest versions whose `rust-version` fits.
- `unsafe_code = "forbid"` applies to project crates. Toolkit crates may contain `unsafe`, as the crypto and storage dependencies already do.
- The license allowlist in [deny.toml](https://github.com/Web4everyone32/LorexisVault/blob/v0.1.0-alpha.1/deny.toml) is Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, MIT, Unicode-3.0, and Zlib.
- The app is offline-first: no telemetry, no remote content, and no network access by default.
- `vault-core` keeps the vault key in `UnlockedVault` and returns plaintext as `RecordContents`, which wipes on drop. The UI layer should hold plaintext for as short a time and in as few copies as possible.

## Method

All measurements were taken on 2026-12-22 on Windows 11 x86_64 with Rust 1.100.1 (stable) and Rust 1.89.0. Each candidate got a throwaway crate (`cargo new`, then `cargo add`) outside the repository. Each crate was resolved twice:

- **Latest**: the newest stable release, with no `rust-version`.
- **At 1.89**: `rust-version = "1.89"` with a loose version requirement, so the MSRV-aware resolver picks the newest compatible release. This is what the workspace would actually get.

The measurements in each probe:

- **Crate counts** are unique packages from `cargo tree -e normal,build`, once for the host (Windows) and once with `--target all`, plus the number of `[[package]]` entries in the lockfile. Lockfile entries include optional platform crates and dev-only resolution entries, so the `--target all` count is the better measure of what a cross-platform build compiles.
- **Advisories**: `cargo audit` 0.23.0 with the RustSec database fetched the same day, run against each lockfile.
- **Licenses**: `cargo deny check licenses`, run with the repository's own `deny.toml` copied into each probe.
- **Versions, dates, licenses, and declared MSRVs**: the crates.io API.
- **Activity and advisories**: the GitHub REST API and GitHub Security Advisories.

The probe crate's own "unlicensed" error is excluded from the license results. Only the recommended candidate was compiled (`cargo +1.89 check --locked`). That compile ran its dependencies' build scripts in the scratch directory without first reading them. Doing that is a step of the full review that would follow acceptance, not part of this probe.

Default features were used except where noted. Tauri was probed as the `tauri` crate alone. A Tauri app also needs `tauri-build`, the Tauri CLI, and an npm frontend toolchain (React, a bundler, Tailwind). That npm graph was **not measured** and is not included in any count below.

## Candidates

### Summary

| | Tauri 2 | Slint | egui / eframe | iced | Dioxus desktop |
|---|---|---|---|---|---|
| Latest stable (date) | [2.13.1](https://crates.io/crates/tauri/2.13.1) (2026-12-12) | [1.19.1](https://crates.io/crates/slint/1.19.1) (2026-11-24) | [0.38.1](https://crates.io/crates/eframe/0.38.1) (2026-12-15) | [0.14.0](https://crates.io/crates/iced/0.14.0) (2025-12-07) | [0.7.10](https://crates.io/crates/dioxus/0.7.10) (2026-07-30) |
| Latest declared MSRV | 1.92 | 1.95 | 1.95 | 1.88 | 1.83 (dioxus), 1.76 (dioxus-desktop) |
| Resolves at 1.89 to | tauri 2.11.6 (MSRV 1.77.2), wry 0.55.1, tao 0.35.3 | slint 1.16.1 (MSRV 1.88) | eframe 0.33.3 (MSRV 1.88), released 2025-12-11 | iced 0.14.0 | dioxus 0.7.10 with wry 0.53.5 |
| Crate license | Apache-2.0 OR MIT | GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0 | MIT OR Apache-2.0 | MIT | MIT OR Apache-2.0 |
| Packages, latest: host / all targets / lockfile | 208 / 372 / 378 | 250 / 495 / 543 | 181 / 400 / 422 (defaults, wgpu); 121 / 330 / 364 (glow only) | 166 / 367 / 383 | 284 / 535 / 545 |
| Packages at 1.89: host / all targets / lockfile | 240 / 400 / 435 | 270 / 495 / 539 | 126 / 328 / 390 (defaults); 125 / 321 / 356 (glow only) | 166 / 368 / 384 | 284 / 535 / 545 |
| `deny.toml` license rejections | 6: MPL-2.0 (`cssparser`, `cssparser-macros`, `dtoa-short`, `option-ext`, `selectors`), Apache-2.0 WITH LLVM-exception (`target-lexicon`) | 14: every `slint` / `i-slint-*` crate, plus BSL-1.0 (`clipboard-win`, `error-code`) and Unlicense (`ksni`) | 3: BSL-1.0 (`clipboard-win`, `error-code`), and `epaint_default_fonts` = `(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0` | 3: BSL-1.0 (`clipboard-win`, `error-code`), CC0-1.0 (`hexf-parse`) | 7: the Tauri MPL-2.0 set, LLVM-exception, and `libfuzzer-sys` |
| RustSec vulnerabilities (latest / at 1.89) | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| RustSec warnings, latest | none | 7 unmaintained | 4 unmaintained | 5 unmaintained, 1 unsound | 3 unmaintained, 2 unsound |
| Screen readers | OS webview's accessibility tree | AccessKit | AccessKit, on by default | none | OS webview's accessibility tree |
| Secrets live in | webview JS heap (renderer process) | Rust process memory | Rust process memory | Rust process memory | webview DOM and JS heap |
| Packaging | built-in bundler | external tool | external tool | external tool | `dx` CLI bundler |
| Commits on default branch since 2026-09-22 | ≥100 | ≥100 | ≥100 | ≥100 | ≥100 |

The commit counts hit the GitHub API's page size of 100, so each project made at least 100 commits in the 90 days before the probe. That shows each one is active. It does not rank them.

### Tauri 2

- **Releases**: 2.13.1 (2026-12-12) declares Rust 1.92, and the 2.12 line declares 1.90. At 1.89 the resolver picks 2.11.6 (2026-09-19, MSRV 1.77.2). Tauri 3.0.0-alpha.7 (2026-12-13) is in development. [crates.io](https://crates.io/crates/tauri/versions)
- **Advisories**:
  - [GHSA-w28w-mhc8-qvjv](https://github.com/tauri-apps/tauri/security/advisories/GHSA-w28w-mhc8-qvjv), high, 2026-09-26. The internal channel fetch command bypasses the IPC ACL, so one WebView can read another's queued responses. Affects 2.0.0 to 2.11.5, fixed in 2.11.6.
  - [GHSA-7gmj-67g7-phm9](https://github.com/tauri-apps/tauri/security/advisories/GHSA-7gmj-67g7-phm9), medium, 2026-05-06. Origin confusion on Windows and Android lets remote pages call local-only IPC. Fixed in 2.11.1.
  - The release the 1.89 resolver picks, 2.11.6, is exactly the first release that fixes both. Fixes after 2.11.6 would have to come from a 2.11.x patch release, because the 2.12 and 2.13 lines need Rust 1.90 or 1.92.
- **RustSec**: the latest graph has no warnings. The graph at 1.89 adds unmaintained `chrono`, `proc-macro-error`, and five `unic-*` crates, and [RUSTSEC-2024-0429](https://rustsec.org/advisories/RUSTSEC-2024-0429) (unsound `glib` 0.18.5 iterators, Linux only).
- **Licenses**: the MPL-2.0 crates come through `tauri-utils` HTML processing. MPL-2.0 is OSI-approved, file-level copyleft. Allowing it would need a `deny.toml` change.
- **Accessibility, IME, and clipboard**: these come from the platform webview (WebView2, WKWebView, WebKitGTK), which exposes the page through each OS's accessibility API and handles IME natively. That is the most mature accessibility path of the five candidates, but this review did not test it. The clipboard plugin `tauri-plugin-clipboard-manager` uses `arboard`. Its 2.4 and 2.5 releases declare Rust 1.90, so at 1.89 the resolver would pick 2.3.3 (2026-08-31, MSRV 1.77.2).
- **Secrets**: a secret shown or typed in the UI is serialized as JSON over IPC into a JavaScript string in the webview's renderer process. JS strings are immutable and garbage-collected, so they cannot be wiped. The master passphrase would be typed into an HTML `<input>`, so it exists in the renderer before Rust ever sees it. Copy-to-clipboard can stay entirely in Rust. Reveal, edit, and unlock cannot.
- **Attack surface**:
  - HTML and JS rendering. An XSS in the frontend becomes IPC calls into the vault.
  - The IPC layer and its capability and permission configuration. Both 2026 advisories are in this layer.
  - The npm supply chain, which this review did not measure.
  - Linux WebKitGTK, whose security updates depend on the distribution.
  - Tauri's model treats the frontend as untrusted and offers capabilities, scopes, CSP, and an isolation pattern to contain it. [Tauri security](https://v2.tauri.app/security/)
- **Packaging**: the built-in bundler produces .deb, RPM, AppImage, Flatpak, Snap, .app, DMG, and Windows installers, with signing guides for each OS. This matches the roadmap's release targets most directly. [Distribute](https://v2.tauri.app/distribute/), [signing for Windows](https://v2.tauri.app/distribute/sign/windows/), [macOS](https://v2.tauri.app/distribute/sign/macos/), [Linux](https://v2.tauri.app/distribute/sign/linux/)

### Slint

- **Releases**: 1.19.1 (2026-11-24) declares Rust 1.95, and 1.17 to 1.18 declare 1.92. At 1.89 the resolver picks 1.16.1 (2026-04-23, MSRV 1.88).
- **License**: the crates declare `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0`. None of these options is in `deny.toml`. The [Royalty-free License 2.0](https://github.com/slint-ui/slint/blob/master/LICENSES/LicenseRef-Slint-Royalty-free-2.0.md):
  - permits use in desktop, mobile, and web applications;
  - excludes embedded systems;
  - excludes distributing the software on its own;
  - excludes distributing an application that "exposes the APIs, in part or in total";
  - requires attribution, either the AboutSlint widget in an About screen or a Slint badge on the download page.
  - It is not an OSI license and does not grant redistribution of Slint under Apache-2.0.
  - Choosing GPL-3.0 instead would make the distributed desktop binary GPL-3.0, while the project is Apache-2.0.
  - The third option is a paid commercial license.
- **Advisories**: three 2026 GHSAs ([GHSA-xrrr-hmp5-g7h7](https://github.com/slint-ui/slint/security/advisories/GHSA-xrrr-hmp5-g7h7), [GHSA-p64q-493c-6mmq](https://github.com/slint-ui/slint/security/advisories/GHSA-p64q-493c-6mmq), [GHSA-2jqx-548f-7fj8](https://github.com/slint-ui/slint/security/advisories/GHSA-2jqx-548f-7fj8)) affect `slint-viewer`, `slint-lsp`, and `i-slint-live-preview`. These are developer tools, not the runtime library. RustSec lists unmaintained `bincode`, `chrono`, `pin-utils`, `ttf-parser`, and the `zbus_names`/`zvariant` crates. At 1.89 the graph adds `rustybuzz`.
- **Accessibility**: Slint uses AccessKit, which is present in the lockfile for Windows, macOS, Unix (AT-SPI), and iOS. IME and clipboard go through winit and `arboard`.
- **Secrets**: these stay in Rust memory, but the declarative `.slint` property model stores text as Slint's own `SharedString`. Whether that type can be wiped was not checked.
- **Other**: the declarative markup and live preview suit a separate UI/UX track. Packaging needs an external tool.

### egui / eframe

- **Releases**: 0.38.1 (2026-12-15) declares Rust 1.95, and 0.34 to 0.35 declare 1.92. At 1.89 the resolver picks 0.33.3 (2025-12-11, MSRV 1.88), with AccessKit 0.21.1. No 0.33.x patch release followed 0.34.0 (2026-03-26). [GitHub releases](https://github.com/emilk/egui/releases)
- **License**: the crates are MIT OR Apache-2.0. Two exceptions:
  - The default `default_fonts` feature embeds Hack, Noto Emoji, and Ubuntu-Light, under OFL-1.1 and the Ubuntu Font Licence. Disabling the feature removes them, but then the app must ship or load a font itself. 0.33.3 has no `system_fonts` feature.
  - `arboard` brings in `clipboard-win` and `error-code` under BSL-1.0, an OSI-approved permissive license. Tauri's clipboard plugin also uses `arboard`, so any candidate with a clipboard-clear feature will probably need BSL-1.0.
- **RustSec**: no vulnerabilities. The warnings are all unmaintained notices:
  - `ttf-parser` 0.25.1, through `ab_glyph` and `epaint` font loading;
  - `zbus_names`, `zvariant`, and `zvariant_derive`, through `accesskit_unix` → `accesskit_atspi_common`, which is Linux screen-reader support. Removing these drops Linux screen readers.
  - At 1.89, `paste` is also flagged.
- **Accessibility**: `accesskit` is on by default in eframe. egui's README says AccessKit covers Windows and macOS. The 0.33.3 graph does include `accesskit_unix` (AT-SPI) under `egui-winit`, so Linux support is wired in but not verified here. `egui_kittest` drives UI tests through the AccessKit tree.
- **Secret handling**: checked in the `egui` 0.33.3 source, `widgets/text_edit/builder.rs`:
  - With `.password(true)`, the layouter masks the text before building the galley. The galley cache and the AccessKit node therefore see only replacement characters.
  - The AccessKit role is `PasswordInput`.
  - Copy and cut are suppressed for password fields.
  - However, the undo history stores `(cursor, text.as_str().to_owned())` plaintext copies in `TextEditState`, inside egui memory. Those copies are never wiped. The app must clear the undoer and remove the widget state after submit.
  - Key and IME input arrive as `String` events, which are never wiped either.
  - `TextEdit` accepts any `TextBuffer` implementation, so a fixed-capacity, wiped-on-drop buffer can avoid reallocation copies.
  - Zeroization is therefore **feasible but partial**. It is not guaranteed.
- **IME and clipboard**: IME goes through winit's events. The quality of CJK input was not tested. `arboard` 3.7.0 supports clipboard-history exclusion:
  - Windows `exclude_from_history`, `exclude_from_cloud`, and `exclude_from_monitoring`;
  - macOS `org.nspasteboard.ConcealedType`, a community convention;
  - Linux `x-kde-passwordManagerHint`.
- **Attack surface**: no HTML or JS engine, no IPC boundary, and no remote-content loader in the app. The surface left is font parsing, image decoding (`image`), OpenGL or wgpu drivers, and the windowing system.
- **Compile check**: `cargo +1.89 check --locked` PASSED for a probe with `#![forbid(unsafe_code)]` and a password `TextEdit`, using eframe 0.33.3 with `accesskit`, `glow`, `wayland`, and `x11` (defaults disabled).
- **Packaging**: needs an external tool (see Decision).

### iced

- **Releases**: 0.14.0 (2025-12-07, MSRV 1.88) is the latest release and also the one picked at 1.89. The previous release was 0.13.1 (2024-09-19). The README calls iced "experimental software".
- **Accessibility**: there is no AccessKit in the resolved graph. Issue [#552 "Implement accessibility support"](https://github.com/iced-rs/iced/issues/552) is open. That fails the Phase 10 item "Test accessibility".
- **RustSec**: [RUSTSEC-2026-0253](https://rustsec.org/advisories/RUSTSEC-2026-0253) (unsound `lru` 0.16.4), plus unmaintained `paste`, `ttf-parser`, and the `zbus`/`zvariant` crates.
- **Verdict**: rejected for v0.1.0 because it has no screen-reader support.

### Dioxus desktop

- **Releases**: 0.7.10 (2026-07-30). 0.8.0-alpha.4 (2026-11-27) is in development.
- **Architecture**: Rust logic runs natively and renders into a wry webview. Input values and rendered text live in the webview DOM and JS heap, so the secret-handling limits of Tauri apply. Dioxus has no capability or ACL layer comparable to Tauri's documented one (based on Tauri's docs; not verified in Dioxus docs).
- **RustSec**: unsound [RUSTSEC-2024-0429](https://rustsec.org/advisories/RUSTSEC-2024-0429) (`glib` 0.18.5) and [RUSTSEC-2026-0097](https://rustsec.org/advisories/RUSTSEC-2026-0097) (`rand` 0.7.3), plus unmaintained `fxhash`, `paste`, and `proc-macro-error`. It has the largest graph of the five candidates.
- **Verdict**: rejected. It has Tauri's webview exposure without Tauri's hardening or bundler, and the largest graph.

## Decision (proposed)

Use **egui with eframe** for the v0.1.0 desktop MVP. Enable the `glow` renderer, `accesskit`, `wayland`, and `x11` features, and disable `default_fonts`. eframe 0.33.3 has no `system_fonts` feature. With `default_fonts` off, the app must supply its own font. It can either bundle a font file, whose license must be reviewed (most open UI fonts, such as Noto and Inter, are OFL-1.1), or load OS font files from fixed per-platform paths at runtime, without a discovery crate. The second option needs CJK coverage checks for IME. The choice is open question 2. Use `arboard` directly for clipboard writes, so the app can set the history exclusion flags.

**Security reasoning.** A password vault's highest-value secret is the master passphrase, and its most common display is a revealed password.

- With eframe, both stay inside the Rust process. They live in buffers the app owns and that wipe on drop, except for the known egui copies listed above (undo history and input events). The app can clear those after each use.
- With a webview, both cross a serialization boundary into a garbage-collected JS heap in a separate renderer process. They cannot be wiped there, and any frontend injection reaches the vault through IPC.
- Tauri's IPC layer had two access-control advisories in 2026. Tauri also brings an unmeasured npm supply chain.
- eframe has the smallest compile graph of the AccessKit-capable candidates (321 packages for all targets at 1.89, glow only), and apart from BSL-1.0 (`arboard`) and whichever font the app ships, every crate in it is under an allowlisted license.

**Trade-offs accepted.**

- **Accessibility**: AccessKit is less mature than browser accessibility trees. Phase 10's "Test accessibility" item must include NVDA and Narrator on Windows, VoiceOver on macOS, and Orca on Linux. If those tests fail at the MVP gate, **Tauri 2 is the fallback**, with the hardening listed in Consequences.
- **Packaging**: there is no built-in bundler. [cargo-packager](https://github.com/crabnebula-dev/cargo-packager) 0.11.8 (Apache-2.0 OR MIT, used as a development tool, not a dependency) produces MSI (WiX), NSIS, .app, DMG, .deb, and AppImage, matching the roadmap's targets. Its signing support was **not verified**. Signing can run as separate CI steps (`signtool`, `codesign` and `notarytool`, and detached Linux signatures).
- **Look and feel**: egui's immediate-mode widgets need custom theming to look like a consumer application.
- **MSRV**: see question 1 below. At Rust 1.89 the app would pin eframe 0.33.3, which is a year old, five minor releases behind, and receives no patch releases.

This ADR supersedes the "Desktop" row of the roadmap's proposed stack and the wording "Build a Tauri shell" in Phase 10, if accepted.

## Architecture sketch

Two new members.

1. **`crates/vault-app`** has no toolkit dependency. It holds the application session layer that the desktop app, and later the CLI, call into:
   - a session state machine: `Locked`, `Unlocked { store, snapshot, session: UnlockedVault }`, `Error`;
   - an auto-lock timer and a clipboard-clear timer, both driven by an injected `Clock` trait so tests are deterministic;
   - non-secret DTOs for the UI, and a `SecretView` wrapper that wipes on drop for revealed values.
2. **`apps/desktop`** is the eframe binary. It renders state, sends commands, and holds no vault logic.

Command interface, mapped onto existing APIs:

| Command | Maps to | Returns to UI |
|---|---|---|
| `unlock(path, passphrase: Zeroizing<Vec<u8>>)` | `VaultStore::open`, `load`, then `UnlockedVault::unlock` | `Result<VaultSummary, AppError>`; the wrong-passphrase error is uniform |
| `list()` | `UnlockedVault::record_ids`, then `read_record` and entry decoding | `Vec<EntrySummary>`: id, title, username, and updated time only, never the password or notes. [ADR 0007](ADR-0007-metadata-exposure.md) (Accepted, on branch `integrate/priority-1`, not yet on `main` when this was written) keeps every descriptive field inside the encrypted record. These summaries therefore exist only in memory while the vault is unlocked, and are dropped on lock. The entry encoding lives in `crates/vault-core/src/entry.rs` on that branch. |
| `get(id, field)` | `read_record` | `SecretView`, wiped on drop. Only for an explicit reveal or edit. |
| `copy(id, field)` | `read_record`, then `arboard` with history exclusion. The secret never reaches the UI. | `Ok(ClearsAt)` |
| `add(entry)` / `edit(id, entry)` | `insert_record` or `put_record`, then `VaultStore::commit(base, staged.snapshot)` | new id or `Ok`; `StorageError::Conflict` surfaced |
| `remove(id)` | `remove_record`, then `commit` | `Ok` |
| `lock()` | drop the session (`UnlockedVault::lock`), clear egui `TextEditState` and undoers, cancel timers | `Ok` |
| `set_auto_lock(Duration)` / `tick(now)` | timer in `vault-app`; locks on idle, screen lock, or suspend where the OS reports it | `SessionEvent::Locked` |
| `clear_clipboard()` | overwrite with empty content only if the clipboard still holds our value | `Ok` |

Rules for the interface:

- Plaintext crosses into `apps/desktop` only as `SecretView`, and only on an explicit user action.
- Every command is synchronous and runs on a worker thread, because Argon2id takes too long to run on the UI thread. Results return through a channel.
- No command touches the network.
- Errors are typed and never contain secret material.

## UI/UX requirements independent of the toolkit

- Screen inventory and wireframes:
  - first-run onboarding (create vault, passphrase strength and confirmation, recovery package prompt, location choice);
  - unlock;
  - locked state;
  - entry list with search;
  - entry detail (masked fields, reveal, copy with countdown);
  - add and edit entry;
  - password generator;
  - secure note editor;
  - security dashboard placeholder;
  - settings (auto-lock, clipboard timeout, theme, vault location, backup);
  - about and licenses.
- Flows and their error states: wrong passphrase, vault busy or locked by another process, `Conflict` on commit, corrupted vault, interrupted restore, auto-lock while editing (unsaved changes are discarded), and clipboard cleared.
- Light and dark design tokens: colour, type scale, spacing. Contrast must meet WCAG 2.2 AA (4.5:1 for text, 3:1 for UI components).
- A keyboard map: every action reachable without a mouse, visible focus, a logical tab order, shortcuts for lock, search, copy username, copy password, and new entry, and no keyboard traps.
- An accessibility checklist:
  - every control has a name and role;
  - password fields expose the `PasswordInput` role with masked values;
  - status changes (copied, cleared, locked) are announced as live regions;
  - nothing depends on colour alone;
  - layouts work at 200% text scale;
  - reduced motion is respected;
  - a test matrix: NVDA and Narrator (Windows), VoiceOver (macOS), Orca (Linux).
- Microcopy: errors that never echo secrets, timeouts stated in plain words, and wording that avoids security claims stronger than the evidence (for example, no "military-grade").
- Usability test scripts using only synthetic vaults.

## Consequences

- If this ADR is accepted, `eframe`, `arboard`, and their graphs get the full review that [ADR 0005](ADR-0005-recovery-library.md) received before the lockfile changes: read every build script, check archive checksums, run OSV queries, and add a register entry. The unmaintained notices for `zbus_names`, `zvariant`, `zvariant_derive`, and `ttf-parser` would be accepted and recorded for re-review, as `basic-toml` was in ADR 0005.
- A `deny.toml` change is needed for BSL-1.0.
- If Tauri is chosen instead, the minimum hardening is:
  - Rust ≥ 1.92 to track the patched line;
  - a strict CSP with no remote origins;
  - the isolation pattern;
  - a single window and a capability file that allows only the command set above;
  - no shell, HTTP, or filesystem plugins;
  - unlock and reveal treated as accepted JS-heap exposure;
  - an MPL-2.0 allowlist decision;
  - review of the npm lockfile.

## Open questions at the time

1. **MSRV.** Either raise the workspace to Rust 1.95 so the app tracks maintained eframe releases (0.38.x), or accept a pinned eframe 0.33.3 at 1.89. ADR 0006 rules out split MSRVs. Tauri would need 1.92 for its maintained line.
2. **License allowlist and fonts.** Allow BSL-1.0 (`clipboard-win`, `error-code`, needed by any `arboard`-based clipboard). OFL-1.1 is **likely needed** for whichever font is bundled, unless the app loads only OS fonts at runtime. If egui's own bundled fonts are kept, the Ubuntu Font Licence is needed as well. If Tauri is chosen, MPL-2.0 and `Apache-2.0 WITH LLVM-exception`.
3. **Slint.** Are the Royalty-free License's attribution and "exposes the APIs" terms, or GPL-3.0 for the desktop binary, acceptable for an Apache-2.0 project? If not, Slint stays excluded.
4. **Roadmap.** Accept replacing the Tauri, React, TypeScript, and Tailwind stack row.
5. **Signing.** Which Windows Authenticode certificate, Apple Developer ID and notarization account, and Linux signing key should release signing use? Each one costs money or creates an account.

## Not verified

- Linux screen-reader behaviour of egui through `accesskit_unix`. egui's README mentions only Windows and macOS.
- IME quality (CJK) for egui, Slint, and iced.
- cargo-packager signing support.
- Webview accessibility for Tauri and Dioxus.
- Whether Slint's `SharedString` can be wiped.
- The size of the Tauri and Dioxus npm and CLI toolchains.
- Builds on macOS and Linux. Only Windows `cargo check` was run, and only for eframe.

## Appendix: egui dependency probe

Versions are what the MSRV-aware resolver picked with `rust-version = "1.89"` on 2026-12-22. None of these eframe packages was added to the workspace.

| Direct dependency | Version and enabled features | Purpose | Declared MSRV |
| --- | --- | --- | --- |
| [eframe](https://docs.rs/crate/eframe/0.33.3) | 0.33.3 (2025-12-11), defaults disabled, `accesskit`, `glow`, `wayland`, `x11` | Native window, event loop, OpenGL renderer, and AccessKit bridge for `apps/desktop` | 1.88 |
| [eframe](https://docs.rs/crate/eframe/0.38.1) *if MSRV 1.95* | 0.38.1 (2026-12-15), defaults disabled, `accesskit`, `glow`, `wayland`, `x11` | Same, on the maintained release line | 1.95 |
| [arboard](https://docs.rs/crate/arboard/3.7.0) | 3.7.0, defaults to be decided at review | Clipboard writes with history, cloud, and monitoring exclusion, and timed clearing | 1.71.0 |

Notes from the probe (`cargo tree`, `cargo audit` 0.23.0, and `cargo deny check licenses` with the repository `deny.toml`):

- **Graph size**: eframe 0.33.3 with these features resolves to 125 packages for the Windows host and 321 for all targets (356 lockfile entries). Its direct dependencies are `ahash`, `document-features`, `egui`, `egui-winit`, `egui_glow`, `glow`, `glutin`, `glutin-winit`, `image`, `log`, `parking_lot`, `profiling`, `raw-window-handle`, `static_assertions`, `web-time`, `windows-sys`, and `winit` 0.30.13. AccessKit resolves to 0.21.1.
- **Licenses**: `clipboard-win` 5.5.0 and `error-code` 3.4.0 (BSL-1.0, through `arboard`) are rejected by the current allowlist. `epaint_default_fonts` (OFL-1.1 and Ubuntu-font-1.0) is rejected too. With `default_fonts` disabled it is absent from the graph (checked with `cargo tree -i`). The app must then supply a font, which likely brings OFL-1.1 (ADR 0008, open question 2).
- **RustSec**: no vulnerabilities. Unmaintained notices: [RUSTSEC-2026-0192](https://rustsec.org/advisories/RUSTSEC-2026-0192) `ttf-parser` 0.25.1 (through `ab_glyph` and `epaint`), and [RUSTSEC-2026-0370](https://rustsec.org/advisories/RUSTSEC-2026-0370), [RUSTSEC-2026-0371](https://rustsec.org/advisories/RUSTSEC-2026-0371), and [RUSTSEC-2026-0372](https://rustsec.org/advisories/RUSTSEC-2026-0372) for `zvariant`, `zbus_names`, and `zvariant_derive` (through `accesskit_unix`, which provides Linux AT-SPI).
- **Build**: `cargo +1.89 check --locked` PASSED on Windows x86_64 for a `#![forbid(unsafe_code)]` probe. Build scripts were not read before that scratch compile. Reading them is still required.
- **Development tool, not a dependency**: [cargo-packager](https://github.com/crabnebula-dev/cargo-packager) 0.11.8 (Apache-2.0 OR MIT) for MSI, NSIS, DMG, .app, .deb, and AppImage. It needs its own tool review. Its signing support is unverified.
