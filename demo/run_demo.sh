#!/usr/bin/env bash
# Launch the swarmviz compare view.
# Usage:
#   run_demo.sh [SPEED 0|5|10|20] [extra swarmviz args]
#       trust OFF vs ON, black hole, no signatures. Seed: 3 when static, 4 when mobile.
#   run_demo.sh crypto [extra swarmviz args]
#       ECDSA vs ML-DSA-87, no attacker, 10 m/s, seed 4 (ML-DSA-87 congestion collapse).
# Override the seed with SEED=n. Suggested: run_demo.sh 0 --start -6 --speed 1
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
bin="$here/swarmviz/target/release/swarmviz"
m="$root/results/matrix"
if [ ! -x "$bin" ]; then
  source "$HOME/.cargo/env"
  (cd "$here/swarmviz" && nice cargo build --release)
fi
if [ "${1:-}" = "crypto" ]; then
  shift
  seed="${SEED:-4}"
  exec "$bin" "$m/m_ecdsa_off_s10_r${seed}_ton" --compare "$m/m_mldsa87_off_s10_r${seed}_ton" "$@"
fi
speed=5
if [[ "${1:-}" =~ ^(0|5|10|20)$ ]]; then speed="$1"; shift; fi
if [ "$speed" = 0 ]; then seed="${SEED:-3}"; else seed="${SEED:-4}"; fi
exec "$bin" "$m/m_none_black_s${speed}_r${seed}_toff" --compare "$m/m_none_black_s${speed}_r${seed}_ton" "$@"
