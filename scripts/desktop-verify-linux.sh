#!/usr/bin/env bash
# Installs one Linux package, starts the application in a virtual display,
# removes it and checks what remains. For disposable machines such as CI runners.
#
#   scripts/desktop-verify-linux.sh <file.deb|file.rpm> <version> [<older package>]
#
# With an older package it installs that one first and checks that the new one
# replaces it.
#
# The packaged application refuses test drivers by design, so this captures the
# window and checks the image for the colors of the interface. LOREXIS_IMAGES names
# a folder that keeps the image.
#
# Needs xvfb-run, xwininfo and desktop-file-validate. Run it with sudo available and
# not as root, because the browser engine refuses to start as root. It stops before changing anything if LorexisVault is present.
set -euo pipefail

file=$(realpath -- "${1:?usage: desktop-verify-linux.sh <package> <version>}")
version=${2:?usage: desktop-verify-linux.sh <package> <version>}
earlier=${3:+$(realpath -- "$3")}
package=lorexis-vault
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
notices=$root/apps/desktop/src/generated/third-party-notices.txt
identifier=io.github.web4everyone32.lorexisvault

if [ "${CI:-}" != true ] && [ "${LOREXIS_VERIFY_OUTSIDE_CI:-}" != 1 ]; then
  echo "error: this script installs software; run it in CI, or set LOREXIS_VERIFY_OUTSIDE_CI=1 on a disposable machine" >&2
  exit 1
fi

ok() { echo "ok: $*"; }
fail() {
  echo "FAILED: $*" >&2
  exit 1
}
as_root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }

for tool in xvfb-run xwininfo desktop-file-validate; do
  command -v "$tool" >/dev/null || fail "$tool is not installed"
done

config=${XDG_CONFIG_HOME:-$HOME/.config}/$identifier
for trace in /usr/bin/$package "$config" "${XDG_DATA_HOME:-$HOME/.local/share}/$identifier"; do
  [ ! -e "$trace" ] || fail "LorexisVault is or was installed here ($trace); nothing was changed"
done

work=$(mktemp -d)
vault=$HOME/lorexis-verify-$$.lvault
marker=$config/lorexis-verify-$$.txt
installed=
remove_package() {
  case $installed in
    deb) as_root apt-get purge -y "$package" ;;
    rpm) as_root dnf remove -y "$package" ;;
  esac
  installed=
}
cleanup() {
  status=$?
  [ -z "$installed" ] || remove_package || true
  rm -f -- "$vault" "$marker" "$config/settings.json"
  rmdir -- "$config" 2>/dev/null || true
  rm -rf -- "$work"
  exit "$status"
}
trap cleanup EXIT

# Synthetic files that stand for a vault and for saved settings.
echo "synthetic vault stand-in" >"$vault"
mkdir -p -- "$config"
cp -- "$vault" "$marker"
images=$(realpath -- "${LOREXIS_IMAGES:-$work}")
image=$images/window-$(basename -- "${file##*.}").png
# The dark theme has fixed colors, which the image check knows.
echo '{ "theme": "dark", "hideFromCapture": false }' >"$config/settings.json"
cp -- "$config/settings.json" "$work/expected-settings"
cp -- "$vault" "$work/expected"

# Starts a command in a virtual display and waits for a mapped window with our title
# that shows the interface.
start_and_check() {
  cat >"$work/start.sh" <<'INNER'
set -u
setsid "$@" &
pid=$!
visible() { xwininfo -name LorexisVault 2>/dev/null | grep -q 'Map State: IsViewable'; }
result=1
for _ in $(seq 60); do
  kill -0 "$pid" 2>/dev/null || { echo "the application exited" >&2; break; }
  if visible; then
    for _ in $(seq 30); do
      if import -window root -depth 8 "PNG24:$IMAGE" && node "$CHECK_IMAGE" "$IMAGE"; then
        sleep 8
        if kill -0 "$pid" 2>/dev/null && visible; then result=0; fi
        break
      fi
      sleep 1
    done
    break
  fi
  sleep 1
done
[ "$result" = 0 ] || xwininfo -root -tree >&2
# setsid made the application the leader of its own process group.
kill -TERM -- "-$pid" 2>/dev/null
wait "$pid" 2>/dev/null
exit "$result"
INNER
  if ! env QT_QPA_PLATFORM=xcb IMAGE="$image" CHECK_IMAGE="$root/scripts/desktop-check-image.mjs" xvfb-run --auto-servernum --server-args='-screen 0 1280x900x24' \
    bash "$work/start.sh" "$@"; then
    fail "the application does not show its interface; see $image"
  fi
  ok "the application shows its interface and stays open"
  cache=${XDG_CACHE_HOME:-$HOME/.cache}/LorexisVault
  [ ! -e "$cache" ] || fail "the application leaves a cache folder: $cache"
  ok "the application leaves no cache folder"
}

installed_version() {
  case $file in
    *.deb) dpkg-query --show --showformat '${Version}' "$package" ;;
    *.rpm) rpm --query --queryformat '%{VERSION}\n' "$package" ;;
  esac
}

# Installs the older package, if there is one, then the new one over it.
install_packages() { # <install command...>
  if [ -n "$earlier" ]; then
    as_root "$@" "$earlier"
    [ "$(installed_version)" != "$expected" ] || fail "the older package has the same version"
    ok "the older version $(installed_version) is installed"
  fi
  as_root "$@" "$file"
  [ "$(installed_version)" = "$expected" ] || fail "the installed version is not $expected"
  ok "version $expected is installed"
}

# These bring many libraries, so they come only after the checks that would show a
# missing dependency.
install_image_tools() {
  if command -v apt-get >/dev/null; then
    as_root apt-get install -y --no-install-recommends imagemagick
  else
    as_root dnf install -y --setopt=install_weak_deps=False /usr/bin/import
  fi
  command -v node >/dev/null || fail "Node.js is not installed"
}

check_notices() { # <file>
  cmp -- "$1" "$notices" || fail "the third-party notices are missing or differ: $1"
  ok "the third-party notices are installed"
}

check_desktop_entry() {
  desktop-file-validate "$1"
  grep -qx 'Name=LorexisVault' "$1"
  grep -qx "Exec=$package" "$1"
  grep -q '^Categories=.*Utility' "$1"
  ok "the desktop entry is valid"
}

check_installed() {
  [ -x /usr/bin/$package ] || fail "/usr/bin/$package is missing"
  library=/usr/lib/$package
  [ ! -e "$library/$package-e2e" ] || fail "the program for tests is installed"
  # The theme plugins are optional, and the package only recommends GTK.
  missing=$(find "$library" -type f \( -name '*.so*' -o -name "$package" -o -name QtWebEngineProcess \) \
    ! -path '*/platformthemes/*' -exec sh -c 'ldd "$1" 2>/dev/null | sed -n "s|^\s*\(.*\) => not found|$1: \1|p"' _ {} \;)
  [ -z "$missing" ] || fail "a shared library is missing: $missing"
  ok "the package dependencies provide every shared library"
  check_desktop_entry /usr/share/applications/LorexisVault.desktop
  ls /usr/share/icons/hicolor/*/apps/$package.png >/dev/null
  install_image_tools
  start_and_check /usr/bin/$package
}

check_removed() {
  for path in /usr/bin/$package /usr/lib/$package /usr/share/applications/LorexisVault.desktop "$1"; do
    [ ! -e "$path" ] || fail "$path remains after removal"
  done
  ok "the installed files are gone"
}

case $file in
  *.deb)
    expected=${version/-/\~}
    dpkg-deb --field "$file"
    [ "$(dpkg-deb --field "$file" Package)" = "$package" ] || fail "unexpected package name"
    [ "$(dpkg-deb --field "$file" Version)" = "$expected" ] || fail "the version is not $expected"
    if [ "$expected" != "$version" ]; then
      dpkg --compare-versions "$expected" lt "${version%%-*}" || fail "$expected does not sort before the release"
    fi
    dpkg-deb --field "$file" Depends | grep -q 'libnss3' || fail "the dependencies of the browser engine are missing"
    as_root apt-get update
    installed=deb
    install_packages apt-get install -y --no-install-recommends
    check_notices /usr/share/doc/$package/copyright
    if [ -e /etc/apparmor.d/abi/4.0 ]; then
      [ -e /etc/apparmor.d/$package ] || fail "the AppArmor profile is missing"
      sysctl kernel.apparmor_restrict_unprivileged_userns || true
    fi
    check_installed
    remove_package
    check_removed /usr/share/doc/$package/copyright
    [ ! -e /etc/apparmor.d/$package ] || fail "the AppArmor profile remains"
    ;;
  *.rpm)
    expected=${version/-/\~}
    rpm --query --info --package "$file"
    [ "$(rpm --query --package --queryformat '%{NAME}' "$file")" = "$package" ] || fail "unexpected package name"
    [ "$(rpm --query --package --queryformat '%{VERSION}' "$file")" = "$expected" ] || fail "the version is not $expected"
    rpm --query --package --requires "$file" | grep -q 'libnss3.so' || fail "the dependencies of the browser engine are missing"
    if rpm --query --package --requires "$file" | grep -i 'libqt6'; then fail "the package wants a library that it contains"; fi
    installed=rpm
    # The package is not signed; dnf checks it only against its own digest.
    install_packages dnf install -y --setopt=install_weak_deps=False --nogpgcheck
    cmp -- /usr/share/licenses/$package/LICENSE "$root/LICENSE" || fail "the license is missing"
    check_notices /usr/share/licenses/$package/third-party-notices.txt
    check_installed
    remove_package
    check_removed /usr/share/licenses/$package/LICENSE
    ;;
  *) fail "not a DEB or RPM: $file" ;;
esac

for path in "$vault" "$marker"; do
  cmp -s -- "$path" "$work/expected" || fail "$path changed"
done
cmp -s -- "$config/settings.json" "$work/expected-settings" || fail "the settings changed"
ok "the files standing for a vault and for settings are unchanged"
echo "PASSED: $(basename -- "$file")"
