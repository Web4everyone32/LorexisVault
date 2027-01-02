#!/usr/bin/env bash
# Prepares Python for a CI job: a locked uv, the Python runtime that the packages
# contain, and a virtual environment with one of the locks.
#
#   scripts/ci-setup.sh <app|package|dev> [<Python version>]
set -euo pipefail

lock=${1:?usage: ci-setup.sh <app|package|dev> [<version>]}
version=${2:-3.13.14}
if [ "$RUNNER_OS" = Windows ]; then base=python folder=Scripts; else base=python3 folder=bin; fi

if ! command -v uv >/dev/null || [ "$(uv --version | cut -d' ' -f2)" != "$(sed 's/uv==//' requirements/uv.in)" ]; then
  "$base" -m venv "$RUNNER_TEMP/uv"
  "$RUNNER_TEMP/uv/$folder/python" -m pip install --quiet --disable-pip-version-check --no-input \
    --only-binary :all: --require-hashes --requirement requirements/uv.txt
  PATH="$RUNNER_TEMP/uv/$folder:$PATH"
  echo "$RUNNER_TEMP/uv/$folder" >>"$GITHUB_PATH"
fi

uv python install --no-bin "$version"
uv venv --managed-python --python "$version" .venv
uv pip install --python ".venv/$folder/python" --only-binary :all: --require-hashes \
  --requirement "requirements/$lock.txt"
environment="$PWD/.venv"
[ "$RUNNER_OS" != Windows ] || environment=$(cygpath -w "$environment")
echo "VIRTUAL_ENV=$environment" >>"$GITHUB_ENV"
echo "$PWD/.venv/$folder" >>"$GITHUB_PATH"
".venv/$folder/python" -c 'import sqlite3, sys; print("Python", sys.version); print("SQLite", sqlite3.sqlite_version)'
