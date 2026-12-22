#!/usr/bin/env bash
# Installs or runs one Linux package, starts the application in a virtual display,
# removes it and checks what remains. For disposable machines such as CI runners.
#
#   scripts/desktop-verify-linux.sh <file.deb|file.rpm|file.AppImage> <version>
#
# Needs xvfb-run, xwininfo and desktop-file-validate. Run it as root or with sudo
# available. It stops before changing anything if LorexisVault is present.
set -euo pipefail

file=$(realpath -- "${1:?usage: desktop-verify-linux.sh <package> <version>}")
version=${2:?usage: desktop-verify-linux.sh <package> <version>}
package=lorexis-vault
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
  rm -f -- "$vault" "$marker"
  rmdir -- "$config" 2>/dev/null || true
  rm -rf -- "$work"
  exit "$status"
}
trap cleanup EXIT

# Synthetic files that stand for a vault and for saved settings.
echo "synthetic vault stand-in" >"$vault"
mkdir -p -- "$config"
cp -- "$vault" "$marker"
cp -- "$vault" "$work/expected"

# Starts a command in a virtual display and waits for a mapped window with our title.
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
    sleep 8
    if kill -0 "$pid" 2>/dev/null && visible; then result=0; fi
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
  if ! env GDK_BACKEND=x11 xvfb-run --auto-servernum --server-args='-screen 0 1280x900x24' \
    bash "$work/start.sh" "$@"; then
    fail "the application does not keep a window open"
  fi
  ok "the application opens a window and keeps it open"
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
  if ldd /usr/bin/$package | grep 'not found'; then fail "a shared library is missing"; fi
  ok "the package dependencies provide every shared library"
  check_desktop_entry /usr/share/applications/LorexisVault.desktop
  ls /usr/share/icons/hicolor/*/apps/$package.png >/dev/null
  start_and_check /usr/bin/$package
}

check_removed() {
  for path in /usr/bin/$package /usr/share/applications/LorexisVault.desktop "$1"; do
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
    dpkg-deb --field "$file" Depends | grep -q 'libwebkit2gtk-4.1-0' || fail "the WebKitGTK dependency is missing"
    as_root apt-get update
    installed=deb
    as_root apt-get install -y --no-install-recommends "$file"
    [ -f /usr/share/doc/$package/copyright ] || fail "the license is missing"
    check_installed
    remove_package
    check_removed /usr/share/doc/$package/copyright
    ;;
  *.rpm)
    expected=${version/-/\~}
    rpm --query --info --package "$file"
    [ "$(rpm --query --package --queryformat '%{NAME}' "$file")" = "$package" ] || fail "unexpected package name"
    [ "$(rpm --query --package --queryformat '%{VERSION}' "$file")" = "$expected" ] || fail "the version is not $expected"
    rpm --query --package --requires "$file" | grep -q 'libwebkit2gtk-4.1.so.0' || fail "the WebKitGTK dependency is missing"
    installed=rpm
    # The package is not signed; dnf checks it only against its own digest.
    as_root dnf install -y --setopt=install_weak_deps=False --nogpgcheck "$file"
    [ -f /usr/share/licenses/$package/LICENSE ] || fail "the license is missing"
    check_installed
    remove_package
    check_removed /usr/share/licenses/$package/LICENSE
    ;;
  *.AppImage)
    cp -- "$file" "$work/app.AppImage"
    chmod +x "$work/app.AppImage"
    (cd "$work" && ./app.AppImage --appimage-extract >/dev/null)
    check_desktop_entry "$work/squashfs-root/usr/share/applications/LorexisVault.desktop"
    [ -f "$work/squashfs-root/usr/share/doc/$package/copyright" ] || fail "the license is missing"
    # Hosted runners and containers may have no FUSE.
    start_and_check "$work/app.AppImage" --appimage-extract-and-run
    ;;
  *) fail "not a DEB, RPM or AppImage: $file" ;;
esac

for path in "$vault" "$marker"; do
  cmp -s -- "$path" "$work/expected" || fail "$path changed"
done
ok "the files standing for a vault and for settings are unchanged"
echo "PASSED: $(basename -- "$file")"
