# Development guide

This guide takes a fresh clone to a tested build. Run the commands from the repository root. They work in PowerShell and in a Linux shell, unless they say otherwise.

## What you need

| Tool | Version | Needed for |
| --- | --- | --- |
| [Python](https://www.python.org/) | 3.12 or later. The packages use 3.13 | Everything |
| [Node.js](https://nodejs.org/) | 22.22.2 or later in the 22 series, or 24.15 or later | The desktop interface |
| [uv](https://docs.astral.sh/uv/) | The version in `requirements/uv.in` | Changing dependencies only |

No compiler is needed: every dependency is installed as a finished wheel. Development is supported on Windows and Linux with a 64-bit Intel or AMD processor.

On Linux the browser engine needs system libraries. On Ubuntu, `scripts/ci-linux-libraries.sh` installs them.

## Get the code and its dependencies

```sh
git clone https://github.com/Web4everyone32/LorexisVault.git
cd LorexisVault
python -m venv .venv
```

Activate the environment with `.venv\Scripts\Activate.ps1` in PowerShell, or `. .venv/bin/activate` on Linux. Then:

```sh
python -m pip install --only-binary :all: --require-hashes -r requirements/dev.txt
npm ci --prefix apps/desktop
```

The files in `requirements/` and `package-lock.json` pin every version with its hash. Install scripts of npm packages are turned off in `apps/desktop/.npmrc`.

## Run

The command line tool needs neither Node.js nor Qt:

```sh
python -m lorexisvault.cli --help
```

The desktop application shows the built interface, so build it first and again after each change to it:

```sh
npm run --prefix apps/desktop build
python -m lorexisvault.desktop
```

Use a separate vault with made-up data. A checkout uses the same settings folder as an installed version.

## Test

```sh
ruff format --check .
ruff check .
mypy
python -m pytest -n auto --ignore=tests/desktop
python -m pytest tests/desktop
```

The interface:

```sh
npm run --prefix apps/desktop check
npm test --prefix apps/desktop
npm run --prefix apps/desktop build
```

| Folder | What it tests |
| --- | --- |
| `tests/unit` | Single modules, with property-based tests |
| `tests/integration` | Vault files, backups, recovery, the command line tool and the commands of the interface |
| `tests/compatibility` | [Stored files](../tests/fixtures/README.md) of the first version, and independent implementations of the formats |
| `tests/desktop` | The window with the real browser engine |

Two tests write about 1 GiB each and run only with `python -m pytest -m slow`. The test of the system clipboard runs only in CI, because it would replace what you copied.

### Dependency checks

Run these after any dependency change. CI runs them on every pull request.

```sh
pip-audit --strict --require-hashes --disable-pip -r requirements/dev.txt
npm audit --prefix apps/desktop
python scripts/notices.py --check
```

To change a Python dependency, edit `pyproject.toml` and run `python scripts/lock.py`. Add `--upgrade` to take newer versions. [Dependencies](DEPENDENCIES.md) explains how to review a package. If the last command above fails, [write the notices again](RELEASING.md#third-party-notices).

### End-to-end test

CI drives the packaged application on Windows and Linux for every pull request. You can run the same test against your checkout after `npm run build`. Give it the path of Python, and optionally of a packaged `lvault`:

```powershell
$env:PYTHON = (Get-Command python).Source
node apps/desktop/e2e/run.mjs apps/desktop/e2e/app.py
```

Outside CI it leaves the file dialogs and the clipboard alone, because they would interrupt your work.

## Build the packages

```sh
python scripts/package.py programs
python scripts/package.py installers
python scripts/package.py archive
```

The results are in `build/packages`. Each system builds only its own packages. Windows needs [NSIS](https://nsis.sourceforge.io/) 3 and [WiX](https://github.com/wixtoolset/wix3) 3.14. Linux needs `dpkg-dev` and `rpm`. The [release guide](RELEASING.md) describes the released files.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| The window says that the interface is missing | Run `npm run --prefix apps/desktop build` |
| `libEGL.so.1`, `libnss3.so` or `libxcb-cursor` is not found | Install the Linux libraries above |
| The application stops with `No usable sandbox` on Ubuntu 24.04 or later | Ubuntu lets only programs with an AppArmor profile build this sandbox. The DEB installs one. For a checkout, copy `packaging/linux/apparmor-profile` to `/etc/apparmor.d`, and change the path in it to your Python. Never turn the sandbox off |
| pip says that no matching distribution was found | There is no wheel for your Python version or processor. Use Python 3.12 or 3.13 on x64 |
| npm warns about an unsupported engine | Update Node.js to a version in the table above |
| Recovery tests are slow | They run scrypt with the production work factor. Do not lower it to make tests faster |
