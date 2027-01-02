# Dependencies

This register records why each direct dependency was accepted and what the review found. The files in `requirements/` and `apps/desktop/package-lock.json` are the current state, and CI checks them on every pull request.

Reviewed on 2027-01-02 for [ADR 0013](decisions/ADR-0013-python-and-qt.md). The register of the Rust version is [in the history](https://github.com/Web4everyone32/LorexisVault/blob/v0.1.0-alpha.1/docs/DEPENDENCIES.md).

## Parts of the application

| Direct dependency | Version | License | Purpose |
| --- | --- | --- | --- |
| [cryptography](https://pypi.org/project/cryptography/) | 51.0.1 | Apache-2.0 OR BSD-3-Clause | All cryptographic primitives: AES-GCM, AES-KW and KWP, Argon2id, HKDF, scrypt, ChaCha20-Poly1305 and HMAC |
| [click](https://pypi.org/project/click/) | 8.5.1 | BSD-3-Clause | Arguments and help of `lvault` |
| [PySide6 Essentials and Addons](https://pypi.org/project/PySide6/) | 6.12.1 | LGPL-3.0-only | The window, file dialogs, the clipboard and the channel to the interface |
| [PySide6 WebEngine](https://pypi.org/project/PySide6-WebEngine/) | 6.12.1.140 | LGPL-3.0-only | The browser engine that shows the interface |

They bring three more packages: `cffi` and `pycparser` for `cryptography`, and `shiboken6` for PySide6. The core and `lvault` install without Qt.

The packages also contain the Python runtime 3.13 from [python-build-standalone](https://github.com/astral-sh/python-build-standalone) with its own OpenSSL and SQLite, and the start program of [PyInstaller](https://pyinstaller.org/), whose license has an exception for programs like this one.

### Compiled Rust code in dependencies

LorexisVault contains no Rust code, and nothing has to be compiled. One dependency of the application contains compiled Rust:

| Package | What is Rust | Alternative |
| --- | --- | --- |
| `cryptography` | The module between Python and OpenSSL, with parsers for keys and certificates that LorexisVault does not use. Its wheel lists every crate in an SBOM | PyCryptodome with argon2-cffi has none. It would need two projects instead of one, each with less review, and its AES-KW and KWP would have to be checked again. Rejected as the weaker choice |

Some development tools contain it as well: Ruff, uv, mypy's parser, and Biome, Rolldown, Lightning CSS and Tailwind CSS for the interface. None of them is part of the packages.

### Qt under the LGPL

Qt and PySide6 are used unchanged under the LGPL 3.0. PyInstaller leaves them as separate files in `_internal/PySide6`, so that anyone can replace them. The notices name the license, its text and the address of the source code. Qt WebEngine contains Chromium, whose parts have many licenses. Their texts are in the notices too.

Qt WebEngine 6.12.1 is based on Chromium 140 with security fixes up to version 157.0.8103.50. New fixes arrive with new Qt versions, so take patch releases of PySide6 quickly.

## Interface packages

`package-lock.json` pins every package with an integrity hash. Install scripts are disabled. The packages in the bundle are React, Radix UI, Zustand, Lucide, `clsx`, `tailwind-merge`, `class-variance-authority` and the Inter font (OFL-1.1). The shadcn components are copied into the repository. Build and test tools under MPL-2.0 (`lightningcss`, `axe-core`) are not part of the packages.

## Development and release tools

| Tool | Use |
| --- | --- |
| Ruff, mypy, pytest, pytest-xdist, Hypothesis | Style, types and tests |
| pip-audit | Advisories for the locked Python packages, from the PyPI and OSV databases |
| `npm audit` | Advisories for the interface packages |
| `scripts/notices.py` | Fails for a license that is not on its list, and writes the notices |
| uv | Writes the locks, and installs the Python runtime in CI. Locked with hashes in `requirements/uv.txt` |
| PyInstaller | Collects the programs and the runtime |
| NSIS 3 and WiX 3.14 | The Windows installers. Both are installed on the hosted runners. WiX 3.14 is under the MS-RL license and needs no fee, unlike later versions |
| [Dependabot](../.github/dependabot.yml) | Opens weekly update pull requests. Review each one against this register |

The workflows use GitHub's own actions, pinned by commit. The RPM is checked in a Fedora 44 container pinned by digest.

## How to review a dependency

1. Say what it is for, and why the standard library or a few lines of code are not enough.
2. Check the exact version: its source, license, maintainers, last releases, advisories and the packages it brings.
3. Check that there are wheels for Windows and Linux on x64. CI installs nothing else, so no install script runs.
4. Look for compiled code in the wheel and where it comes from.
5. Run `python scripts/lock.py`, read the difference, and write the notices again.
6. Record the result here.

An empty advisory result covers known records only. It is not an audit of the source.

## MCP SDK

An SDK for the planned MCP server ([ADR 0012](decisions/ADR-0012-optimized-mcp.md)) will be chosen when that phase starts. The earlier review covered a Rust library and no longer applies. Its conditions for use still do:

- Only the server may depend on the SDK. Leave out its network features.
- Never log whole requests or results, at any level.
- Mark the list of tools as private to one agent.
- Enforce limits for concurrency, rate, time and size in the server.
- Reject unknown argument fields.
