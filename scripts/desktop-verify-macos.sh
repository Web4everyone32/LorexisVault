#!/usr/bin/env bash
# Mounts the DMG, copies the application out, checks its signature and metadata,
# starts it, ends it and cleans up. For CI runners: nothing goes to /Applications.
#
#   scripts/desktop-verify-macos.sh <file.dmg> <version>
set -euo pipefail

dmg=${1:?usage: desktop-verify-macos.sh <file.dmg> <version>}
version=${2:?usage: desktop-verify-macos.sh <file.dmg> <version>}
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

for trace in /Applications/LorexisVault.app "$HOME/Applications/LorexisVault.app" \
  "$HOME/Library/Application Support/$identifier"; do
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
  rm -f -- "$vault"
  rm -rf -- "$work"
  exit "$status"
}
trap cleanup EXIT
mkdir -p "$HOME/Documents" "$work/mount"
echo "synthetic vault stand-in" >"$vault"
cp "$vault" "$work/expected"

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

# Counts on-screen windows of a process that have the size of the main window. The
# message box of a failed start is smaller.
cat >"$work/windows.swift" <<'SWIFT'
import CoreGraphics
import Foundation
let pid = Int(CommandLine.arguments[1])!
let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
func side(_ window: [String: Any], _ name: String) -> Double {
    ((window["kCGWindowBounds"] as? [String: Any])?[name] as? NSNumber)?.doubleValue ?? 0
}
print(list.filter {
    ($0["kCGWindowOwnerPID"] as? Int) == pid && ($0["kCGWindowLayer"] as? Int) == 0
        && side($0, "Width") >= 720 && side($0, "Height") >= 520
}.count)
SWIFT
swiftc -o "$work/windows" "$work/windows.swift"

start_and_check() { # <architecture>
  arch "-$1" "$executable" &
  pid=$!
  count=0
  for _ in $(seq 60); do
    kill -0 "$pid" 2>/dev/null || fail "the application exited ($1)"
    count=$("$work/windows" "$pid")
    [ "$count" = 0 ] || break
    sleep 1
  done
  [ "$count" != 0 ] || fail "the application opens no window ($1)"
  sleep 8
  kill -0 "$pid" 2>/dev/null || fail "the application did not stay open ($1)"
  [ "$("$work/windows" "$pid")" != 0 ] || fail "the window did not stay open ($1)"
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
