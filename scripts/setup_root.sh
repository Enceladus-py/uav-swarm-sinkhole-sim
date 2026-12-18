#!/usr/bin/env bash
# Root-level setup for the CMPE581 UAV sinkhole project.
# Run once:  sudo bash scripts/setup_root.sh
# Installs: Mininet + Mininet-WiFi (system Python), Open vSwitch, wmediumd,
#           hostapd/iw/wireless deps, OpenFlow reference, python3-venv.
# (liboqs + Python libs are already installed locally under third_party/ and .venv/)
set -euo pipefail

if [[ $EUID -ne 0 ]]; then echo "Run with sudo"; exit 1; fi

PROJ="$(cd "$(dirname "$0")/.." && pwd)"
TP="$PROJ/third_party"
USER_NAME="${SUDO_USER:-root}"

echo "==> apt packages"
apt-get update
apt-get install -y python3-venv python3-pip git make gcc pkg-config \
    net-tools iperf iperf3 tcpdump ethtool

echo "==> Mininet-WiFi (-W wifi deps, -l wmediumd, -n mininet core, -f openflow, -v OVS)"
cd "$TP"
# Resume after a partial run with e.g.: sudo INSTALL_FLAGS=-nfv bash scripts/setup_root.sh
bash mininet-wifi/util/install.sh ${INSTALL_FLAGS:--Wlnfv}

# install.sh clones some trees as root; give them back to the user
chown -R "$USER_NAME":"$USER_NAME" "$TP" || true

echo "==> Make liboqs visible system-wide (needed when running nodes as root)"
echo "$TP/oqs-install/lib" > /etc/ld.so.conf.d/cmpe581-liboqs.conf
ldconfig

echo "==> Load wireless simulation module"
modprobe mac80211_hwsim radios=0 || true
lsmod | grep -q mac80211_hwsim && echo "mac80211_hwsim loaded"

echo "==> Smoke test"
mn -c >/dev/null 2>&1 || true
python3 -c "import mn_wifi, mininet; print('mn_wifi import OK')"
echo
echo "Done. Next: bash scripts/check_env.sh   and   sudo bash scripts/smoke_test.sh"
