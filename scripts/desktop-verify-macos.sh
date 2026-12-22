#!/usr/bin/env bash
# Mounts the DMG, copies the application out, checks its signature and metadata,
# starts it, ends it and cleans up. For CI runners: nothing goes to /Applications.
#
#   scripts/desktop-verify-macos.sh <file.dmg> <version>
#
# There is no test driver for the system webview, so it captures the window and
# checks the image for the colors of the interface. LOREXIS_IMAGES names a folder
# that keeps the images. Needs Node.js.
set -euo pipefail

dmg=${1:?usage: desktop-verify-macos.sh <file.dmg> <version>}
version=${2:?usage: desktop-verify-macos.sh <file.dmg> <version>}
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
identifier=io.github.web4everyone32.lorexisvault

if [ "${CI:-}" != true ] && [ "${LOREXIS_VERIFY_OUTSIDE_CI:-}" != 1 ]; then
  echo "error: run this script in CI, or set LOREXIS_VERIFY_OUTSIDE_CI=1 on a disposable machine" >&2
  exit 1
fi

ok() { echo "ok: $*"; }
fail() {
  echo "FAILED: $*" >&2
  exit 1
}

support="$HOME/Library/Application Support/$identifier"
for trace in /Applications/LorexisVault.app "$HOME/Applications/LorexisVault.app" \
  "$support"; do
  [ ! -e "$trace" ] || fail "LorexisVault is or was installed here ($trace); nothing was changed"
done

work=$(mktemp -d)
mounted=
pid=
vault=$HOME/Documents/lorexis-verify-$$.lvault
cleanup() {
  status=$?
  [ -z "$pid" ] || kill -KILL "$pid" 2>/dev/null || true
  [ -z "$mounted" ] || hdiutil detach "$work/mount" -force || true
  rm -f -- "$vault" "$support/settings.json"
  rmdir -- "$support" 2>/dev/null || true
  rm -rf -- "$work"
  exit "$status"
}
trap cleanup EXIT
mkdir -p "$HOME/Documents" "$work/mount"
echo "synthetic vault stand-in" >"$vault"
cp "$vault" "$work/expected"
images=${LOREXIS_IMAGES:-$work}
mkdir -p "$images"
# The window is hidden from screen capture by default. The dark theme has fixed colors.
mkdir -p "$support"
echo '{ "theme": "dark", "hideFromCapture": false }' >"$support/settings.json"

hdiutil verify "$dmg"
mounted=1
# The license file makes hdiutil ask for agreement; the answer goes to its input.
PAGER=cat hdiutil attach "$dmg" -nobrowse -readonly -mountpoint "$work/mount" < <(yes) >/dev/null || {
  mounted=
  fail "the disk image does not mount"
}
[ -L "$work/mount/Applications" ] || fail "the disk image has no Applications link"
app=$work/LorexisVault.app
ditto "$work/mount/LorexisVault.app" "$app"
hdiutil detach "$work/mount"
mounted=
ok "the application was copied out of the disk image"

codesign --verify --deep --strict --verbose=2 "$app"
details=$(codesign --display --verbose=4 "$app" 2>&1)
echo "$details"
grep -q '^Signature=adhoc$' <<<"$details" || fail "the signature is not ad hoc"
grep -q 'flags=.*runtime' <<<"$details" || fail "the hardened runtime is off"
ok "the ad hoc signature is valid and the hardened runtime is on"
# Expected to be rejected: there is no Developer ID and no notarization.
spctl --assess --type execute --verbose "$app" 2>&1 || true

plist() { /usr/libexec/PlistBuddy -c "Print :$1" "$app/Contents/Info.plist"; }
[ "$(plist CFBundleIdentifier)" = "$identifier" ] || fail "unexpected identifier"
[ "$(plist CFBundleShortVersionString)" = "$version" ] || fail "the version is not $version"
[ "$(plist LSMinimumSystemVersion)" = 13.3 ] || fail "the minimum system version is not 13.3"
executable=$app/Contents/MacOS/$(plist CFBundleExecutable)
lipo "$executable" -verify_arch arm64 x86_64 || fail "the application is not universal"
ok "the metadata matches and both architectures are present"
cmp "$app/Contents/Resources/third-party-notices.txt" "$root/apps/desktop/src/generated/third-party-notices.txt" ||
  fail "the third-party notices are missing or differ"
ok "the third-party notices are installed"

# Prints the number of the on-screen window of a process that has the size of the main window. The
# message box of a failed start is smaller.
cat >"$work/window.swift" <<'SWIFT'
import CoreGraphics
import Foundation
let pid = Int(CommandLine.arguments[1])!
let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
func side(_ window: [String: Any], _ name: String) -> Double {
    ((window["kCGWindowBounds"] as? [String: Any])?[name] as? NSNumber)?.doubleValue ?? 0
}
let window = list.first {
    ($0["kCGWindowOwnerPID"] as? Int) == pid && ($0["kCGWindowLayer"] as? Int) == 0
        && side($0, "Width") >= 720 && side($0, "Height") >= 520
}
print((window?["kCGWindowNumber"] as? Int) ?? 0)
SWIFT
swiftc -o "$work/window" "$work/window.swift"

start_and_check() { # <architecture>
  arch "-$1" "$executable" &
  pid=$!
  window=0
  for _ in $(seq 60); do
    kill -0 "$pid" 2>/dev/null || fail "the application exited ($1)"
    window=$("$work/window" "$pid")
    [ "$window" = 0 ] || break
    sleep 1
  done
  [ "$window" != 0 ] || fail "the application opens no window ($1)"
  image=$images/window-$1.png
  shown=
  for _ in $(seq 30); do
    if screencapture -x -o -l "$window" "$image" &&
      sips --matchTo '/System/Library/ColorSync/Profiles/sRGB Profile.icc' "$image" >/dev/null &&
      node "$root/scripts/desktop-check-image.mjs" "$image"; then
      shown=1
      break
    fi
    kill -0 "$pid" 2>/dev/null || fail "the application exited ($1)"
    sleep 1
  done
  [ -n "$shown" ] || fail "the window does not show the interface ($1); see $image"
  ok "the window shows the interface ($1)"
  sleep 8
  kill -0 "$pid" 2>/dev/null || fail "the application did not stay open ($1)"
  [ "$("$work/window" "$pid")" != 0 ] || fail "the window did not stay open ($1)"
  kill -TERM "$pid"
  wait "$pid" 2>/dev/null || true
  pid=
  ok "the application opens a window and keeps it open ($1)"
}
native=$(uname -m)
start_and_check "$native"
if [ "$native" = arm64 ]; then
  if arch -x86_64 /usr/bin/true 2>/dev/null; then
    start_and_check x86_64
  else
    echo "NOT RUN: Rosetta is not installed, so the Intel half was not started"
  fi
fi

cmp -s "$vault" "$work/expected" || fail "the file in Documents changed"
ok "the file in Documents is unchanged"
echo "PASSED: $(basename "$dmg")"
