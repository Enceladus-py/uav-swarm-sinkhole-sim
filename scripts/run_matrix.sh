#!/usr/bin/env bash
# Root entry for the P6 matrix. Usage:
#   sudo bash scripts/run_matrix.sh [--only GLOB] [--seeds 1,2,3] [--dry-run]
PROJ="$(cd "$(dirname "$0")/.." && pwd)"
source "$PROJ/env.sh"
"$PY" -W ignore "$PROJ/scripts/matrix.py" "$@"
rc=$?
mn -c >/dev/null 2>&1
[[ -n "${SUDO_USER:-}" ]] && chown -R "$SUDO_USER:$SUDO_USER" "$PROJ/results" 2>/dev/null
exit $rc
