# source env.sh   — activates project venv and points liboqs-python at the local liboqs build
PROJ="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export OQS_INSTALL_PATH="$PROJ/third_party/oqs-install"
export LD_LIBRARY_PATH="$OQS_INSTALL_PATH/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export PYTHONPATH="$PROJ/src${PYTHONPATH:+:$PYTHONPATH}"
export PY="$PROJ/.venv/bin/python"
source "$PROJ/.venv/bin/activate"
# Run Mininet experiments as root with the venv interpreter:
#   sudo -E $PY experiments/<script>.py
