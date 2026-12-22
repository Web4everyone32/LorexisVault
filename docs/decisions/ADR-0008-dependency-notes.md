# ADR 0008 dependency notes

These are working notes for [ADR 0008](ADR-0008-desktop-framework.md), which is still Proposed. They are not entries in the [dependency register](../progress/DEPENDENCY_REGISTER.md), and none of these crates is in the workspace. Once the ADR is accepted, the lead completes the full review (build scripts, archive checksums, OSV) and moves the rows into the register.

Columns follow the register. Versions are what the MSRV-aware resolver picks with `rust-version = "1.89"`, measured on 2026-12-22. Rows marked *if MSRV 1.95* apply only if the maintainer raises the workspace MSRV (open question 1).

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
