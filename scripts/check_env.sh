#!/usr/bin/env bash
# Verifies the toolchain. No root needed.
PROJ="$(cd "$(dirname "$0")/.." && pwd)"
source "$PROJ/env.sh"
python - <<'EOF'
import importlib
for m in ["oqs", "scapy.all", "cryptography", "psutil", "numpy", "pandas", "matplotlib", "yaml"]:
    try: importlib.import_module(m); print(f"[ok]   {m}")
    except Exception as e: print(f"[FAIL] {m}: {e}")
try:
    import mn_wifi, mininet; print("[ok]   mn_wifi / mininet")
except Exception as e: print(f"[TODO] mn_wifi not installed yet -> sudo bash scripts/setup_root.sh  ({e})")
import oqs
with oqs.Signature("ML-DSA-65") as s:
    pk = s.generate_keypair(); sig = s.sign(b"hello")
    print("[ok]   ML-DSA-65 sign/verify:", s.verify(b"hello", sig, pk), f"(liboqs {oqs.oqs_version()})")
EOF
lsmod | grep -q mac80211_hwsim && echo "[ok]   mac80211_hwsim loaded" || echo "[info] mac80211_hwsim not loaded (Mininet-WiFi loads it automatically)"
command -v ovs-vsctl >/dev/null && echo "[ok]   Open vSwitch" || echo "[TODO] Open vSwitch missing"
command -v wmediumd >/dev/null && echo "[ok]   wmediumd" || echo "[TODO] wmediumd missing"
