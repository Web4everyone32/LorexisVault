#!/usr/bin/env bash
# Rewrites the version of a built DEB so that prereleases sort before the release.
#
#   scripts/desktop-repack-deb.sh <file.deb> <version>
#
# Tauri writes the Cargo version unchanged. Debian reads 0.1.0-alpha.1 as revision
# "alpha.1" of 0.1.0, which is newer than 0.1.0, so apt would refuse the final
# release as a downgrade. A tilde sorts first: 0.1.0~alpha.1 is older than 0.1.0.
set -euo pipefail

deb=${1:?usage: desktop-repack-deb.sh <file.deb> <version>}
version=${2:?usage: desktop-repack-deb.sh <file.deb> <version>}
debian_version=${version/-/\~}

found=$(dpkg-deb --field "$deb" Version)
if [ "$found" != "$version" ]; then
  echo "error: $deb has version '$found', expected '$version'" >&2
  exit 1
fi
if [ "$debian_version" = "$version" ]; then
  echo "$deb: version $version needs no change"
  exit 0
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
dpkg-deb --raw-extract "$deb" "$work/package"
sed -i "s/^Version: .*/Version: $debian_version/" "$work/package/DEBIAN/control"
# gzip, as Tauri uses, because older dpkg releases cannot read zstd.
dpkg-deb --root-owner-group -Zgzip --build "$work/package" "$work/package.deb" >/dev/null

[ "$(dpkg-deb --field "$work/package.deb" Version)" = "$debian_version" ]
dpkg --compare-versions "$debian_version" lt "${version%%-*}"
cp -- "$work/package.deb" "$deb"
echo "$deb: version $version is now $debian_version"
