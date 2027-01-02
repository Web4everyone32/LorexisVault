#!/usr/bin/env bash
# Installs the system libraries that Qt and its browser engine use, which the
# wheels do not contain, and any more packages given as arguments.
set -euo pipefail

sudo apt-get update -qq
packages=(
  libdbus-1-3 libegl1 libfontconfig1 libfreetype6 libgbm1 libgl1 libglib2.0-0 libgssapi-krb5-2
  libnss3 libopengl0 libwayland-client0 libwayland-cursor0 libwayland-egl1 libx11-xcb1
  libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-randr0 libxcb-render-util0
  libxcb-shape0 libxcb-sync1 libxcb-xfixes0 libxcb-xinerama0 libxcb-xinput0 libxcb-xkb1
  libxcomposite1 libxdamage1 libxkbcommon-x11-0 libxkbfile1 libxrandr2 libxshmfence1 libxtst6
  libasound2 libgtk-3-0
)
# Ubuntu 24.04 renamed some of them.
for index in "${!packages[@]}"; do
  if apt-cache policy "${packages[index]}t64" | grep 'Candidate: [0-9]' >/dev/null; then packages[index]+=t64; fi
done
sudo apt-get install -y -qq --no-install-recommends "${packages[@]}" "$@"
