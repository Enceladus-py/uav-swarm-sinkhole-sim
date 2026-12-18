#!/usr/bin/env bash
# sudo bash scripts/run_swarm.sh --n 5 --topo chain --duration 30
PROJ="$(cd "$(dirname "$0")/.." && pwd)"
source "$PROJ/env.sh"
if ! "$PY" -W ignore -c "import mininet, mn_wifi" 2>/dev/null; then
  echo "Mininet-WiFi is not installed. Run first:  sudo bash scripts/setup_root.sh 2>&1 | tee setup_root.log"
  exit 1
fi
mn -c >/dev/null 2>&1
"$PY" "$PROJ/experiments/swarm.py" "$@"
rc=$?
mn -c >/dev/null 2>&1
[[ -n "${SUDO_USER:-}" ]] && chown -R "$SUDO_USER:$SUDO_USER" "$PROJ/results" 2>/dev/null
exit $rc
