#!/usr/bin/env bash
# sudo bash scripts/smoke_test.sh
PROJ="$(cd "$(dirname "$0")/.." && pwd)"
source "$PROJ/env.sh"
if ! "$PY" -W ignore -c "import mininet, mn_wifi" 2>/dev/null; then
  echo "Mininet-WiFi is not installed. Run first:  sudo bash scripts/setup_root.sh 2>&1 | tee setup_root.log"
  exit 1
fi
mn -c >/dev/null 2>&1
"$PY" "$PROJ/experiments/smoke_adhoc.py"
rc=$?
mn -c >/dev/null 2>&1
exit $rc
