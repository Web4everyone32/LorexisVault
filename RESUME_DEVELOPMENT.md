# Resume development

Run the commands from the repository root. They work in PowerShell and in a Linux shell, unless a step says otherwise.

## 1. Check the tools

| Tool | Needed | On the maintainer's machine on 2026-12-23 |
| --- | --- | --- |
| Rust | 1.92 or later | stable 1.100.1, and 1.92.0 for the minimum version check |
| Node.js | 22, or 22.22.2 or later once pull request 7 is merged | 22.19.0 |
| C compiler | MSVC C++ Build Tools on Windows, GCC or Clang on Linux | Installed |
| Python | 3, with `cryptography==49.0.0`, for the format checks only | 3.11.9 |
| cargo-audit, cargo-deny | 0.23.0 and 0.22.3 | Installed |

Linux also needs the WebKitGTK packages that [ci.yml](.github/workflows/ci.yml) installs.

## 2. Get the current code

```sh
git switch main
git status
git pull --ff-only
```

If `git pull` refuses because the local `main` has a commit that GitHub does not have, look at it with `git log origin/main..main`. The handover documents were committed locally first.

Then read [HANDOVER.md](HANDOVER.md), [next tasks](docs/progress/NEXT_TASKS.md) and [AGENTS.md](AGENTS.md).

## 3. Restore the dependencies

```sh
cargo fetch --locked
npm ci --prefix apps/desktop
```

The lockfiles pin every version. Install scripts are turned off in `apps/desktop/.npmrc`.

## 4. Build and run

```sh
cargo run --locked -p lvault -- --help
npm run --prefix apps/desktop build
npm run --prefix apps/desktop tauri -- dev
npm run --prefix apps/desktop tauri -- build
```

`tauri dev` starts the application for development. `tauri build` makes the installers in `target/release/bundle`. The first build takes much longer, because everything is compiled again.

## 5. Test

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --no-fail-fast
npm run --prefix apps/desktop check
npm test --prefix apps/desktop
cargo audit --deny warnings --ignore RUSTSEC-2026-0374
cargo deny --locked check
node scripts/desktop-notices.mjs --check
python crates/vault-format/tests/cose_fixture.py
python crates/vault-format/tests/age_fixture.py
```

Before the pause this gave 597 passed Rust tests, 3 ignored, and 218 passed interface tests. The Rust tests do not need the built interface: the build script creates a placeholder page.

CI runs the end-to-end test on every pull request. To run it here, see the comment at the top of [run.mjs](apps/desktop/e2e/run.mjs).

## 6. Release

Follow [release preparation](docs/RELEASING.md). A tag starts the release workflow, which creates a draft.

## Disk space

A full development build takes tens of gigabytes in `target`. `cargo clean` removes it. Several Git worktrees each get their own `target`, so remove a worktree when its branch is merged.
