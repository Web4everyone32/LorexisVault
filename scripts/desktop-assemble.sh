#!/usr/bin/env bash
# Checks that a folder holds exactly the files of one desktop release, writes
# SHA256SUMS and verifies it.
#
#   scripts/desktop-assemble.sh <folder> <version>
set -euo pipefail

folder=${1:?usage: desktop-assemble.sh <folder> <version>}
version=${2:?usage: desktop-assemble.sh <folder> <version>}
# GitHub refuses release assets of 2 GiB or more.
limit=$((2 * 1024 * 1024 * 1024))

expected=$(LC_ALL=C sort <<EOF
LorexisVault-$version-1.x86_64.rpm
LorexisVault_${version}_amd64.AppImage
LorexisVault_${version}_amd64.deb
LorexisVault_${version}_sbom.cdx.json
LorexisVault_${version}_universal.dmg
LorexisVault_${version}_x64-setup.exe
LorexisVault_${version}_x64_en-US.msi
EOF
)

cd -- "$folder"
found=$(find . -mindepth 1 ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort)
if [ "$found" != "$expected" ]; then
  echo "error: the release files are not the expected ones" >&2
  diff <(echo "$expected") <(echo "$found") >&2 || true
  exit 1
fi

: >SHA256SUMS
while IFS= read -r name; do
  size=$(wc -c <"$name")
  if [ "$size" -eq 0 ] || [ "$size" -ge "$limit" ]; then
    echo "error: $name has $size bytes" >&2
    exit 1
  fi
  printf '%12d  %s\n' "$size" "$name"
  sha256sum --text -- "$name" >>SHA256SUMS
done <<<"$expected"
sha256sum --check --strict SHA256SUMS
