#!/usr/bin/env bash
# Installs NSIS, which makes the EXE installer, on a Windows runner. Its path is
# added for the next steps.
set -euo pipefail

version=3.13
sha256=ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8

folder=$RUNNER_TEMP/nsis
mkdir -p "$folder"
curl --fail --silent --show-error --location --retry 5 --retry-all-errors --output "$folder/nsis.zip" \
  "https://downloads.sourceforge.net/project/nsis/NSIS%203/$version/nsis-$version.zip"
echo "$sha256  $folder/nsis.zip" | tr '\\' / | sha256sum --check --strict
python -c 'import shutil, sys; shutil.unpack_archive(*sys.argv[1:])' "$folder/nsis.zip" "$folder"
cygpath -w "$folder/nsis-$version" >>"$GITHUB_PATH"
