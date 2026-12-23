# Development guide

This guide takes a fresh clone to a tested build. Run the commands from the repository root, unless a step says otherwise. They work in PowerShell and in a Linux shell.

## What you need

| Tool | Version | Needed for |
| --- | --- | --- |
| [Rust](https://rustup.rs/) | 1.92 or later | Everything. The repository selects the stable toolchain with rustfmt and Clippy |
| C compiler | MSVC C++ Build Tools on Windows, GCC or Clang on Linux | The bundled SQLite |
| [Node.js](https://nodejs.org/) | 22.22.2 or later in the 22 series, or 24.15 or later | The desktop interface |
| Python | 3, with `cryptography==49.0.0` | The independent format checks only |

On Linux the desktop application also needs the WebKitGTK libraries. On Debian and Ubuntu:

```sh
sudo apt-get install libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev
```

Windows 10 and 11 normally include the WebView2 runtime. The [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) cover other Linux distributions.

## Get the code and its dependencies

```sh
git clone https://github.com/Web4everyone32/LorexisVault.git
cd LorexisVault
cargo fetch --locked
npm ci --prefix apps/desktop
```

`Cargo.lock` and `package-lock.json` pin every version. Install scripts of npm packages are turned off in `apps/desktop/.npmrc`.

## Build and run

The command line tool needs neither Node.js nor the webview libraries:

```sh
cargo run --locked -p lvault -- --help
```

The desktop application:

```sh
npm run --prefix apps/desktop tauri -- dev
npm run --prefix apps/desktop tauri -- build
```

`tauri dev` starts the application and reloads the interface when you change it. `tauri build` writes the installers to `target/release/bundle`. The first build compiles every dependency and takes much longer than later ones.

## Test

Plain `cargo test` skips the desktop crate, which needs the webview libraries. `--workspace` includes it. The Rust tests do not need a built interface: the build script creates a placeholder page.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --no-fail-fast
cargo doc --workspace --no-deps --locked
```

The interface:

```sh
npm run --prefix apps/desktop check
npm test --prefix apps/desktop
npm run --prefix apps/desktop build
```

### Dependency checks

CI installs these tools at the versions shown. Run them after any dependency change.

```sh
cargo install --locked cargo-audit --version 0.23.0
cargo install --locked cargo-deny --version 0.22.3
cargo audit --deny warnings --ignore RUSTSEC-2026-0374
cargo deny --locked check
npm audit --prefix apps/desktop
node scripts/desktop-notices.mjs --check
```

[Dependencies](DEPENDENCIES.md) explains the accepted advisory and how to review a new package. If the last command fails, [write the notices again](RELEASING.md#third-party-notices).

### Format interoperability

An independent Python implementation checks the vault and recovery formats in both directions. Install `cryptography==49.0.0` in a virtual environment, and run `cargo test` first, because it writes the two files under `target/tmp`.

```sh
python crates/vault-format/tests/sqlite_schema.py
python crates/vault-format/tests/cose_fixture.py
python crates/vault-format/tests/cose_fixture.py --verify-rust target/tmp/rust-v1-vault.json
python crates/vault-format/tests/age_fixture.py
python crates/vault-format/tests/age_fixture.py --verify-rust target/tmp/rust-recovery.age
```

The [fixture notes](../crates/vault-format/tests/fixtures/README.md) say how to regenerate the test vectors.

### End-to-end test

CI drives the built application on Windows and Linux for every pull request. The comment at the top of [run.mjs](../apps/desktop/e2e/run.mjs) shows how to run it. Outside CI it leaves file dialogs and the clipboard alone, because they would interrupt your work. The `end-to-end` job in [ci.yml](../.github/workflows/ci.yml) lists the extra Linux packages and the build options.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| `libsqlite3-sys` fails to build | Install a C compiler. On Windows, add "Desktop development with C++" in the Visual Studio Build Tools |
| `webkit2gtk-4.1` or `gtk+-3.0` is not found | Install the Linux packages above, or leave the desktop crate out by omitting `--workspace` |
| npm warns about an unsupported engine | Update Node.js to a version in the table above |
| Recovery tests are slow | They run scrypt with the production work factor. Do not lower it to make tests faster |
| Cargo says the lockfile needs an update | A manifest changed. Run the command once without `--locked`, then review the change to `Cargo.lock` |
| The disk fills up | A full development build uses tens of gigabytes in `target`. `cargo clean` removes it |
