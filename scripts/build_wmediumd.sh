#!/usr/bin/env bash
# sudo -n /usr/bin/bash scripts/build_wmediumd.sh
# Applies the overhear patch to third_party/wmediumd, builds, installs to /usr/bin/wmediumd.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run with sudo"; exit 1; }
PROJ="$(cd "$(dirname "$0")/.." && pwd)"
W="$PROJ/third_party/wmediumd"
P="$PROJ/scripts/patches/wmediumd-63e9fc9-overhear.patch"
cd "$W"
if git apply --check "$P" 2>/dev/null; then
  git apply "$P"
elif git apply --check -R "$P" 2>/dev/null; then
  echo "patch already applied"
else
  echo "patch neither applies nor is applied"; exit 1
fi
make
[[ -e /usr/bin/wmediumd.orig || ! -e /usr/bin/wmediumd ]] || cp -p /usr/bin/wmediumd /usr/bin/wmediumd.orig
install -m 755 "$W/wmediumd/wmediumd" /usr/bin/wmediumd
[[ -z "${SUDO_USER:-}" ]] || chown -R "$SUDO_USER:$SUDO_USER" "$W"
echo "wmediumd installed (overhear patch)"
