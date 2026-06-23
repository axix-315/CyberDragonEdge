#!/bin/bash
# One-time setup: allow packet capture without root.
# Your venv's python is a symlink to the system Python; we must setcap on the real binary.
set -e
cd "$(dirname "$0")/.."
PYTHON=$(readlink -f .venv/bin/python 2>/dev/null || readlink -f .venv/bin/python3 2>/dev/null || true)
if [ -z "$PYTHON" ] || [ ! -x "$PYTHON" ]; then
  echo "Error: could not find .venv/bin/python. Create the venv first: python3 -m venv .venv"
  exit 1
fi
echo "Venv Python resolves to: $PYTHON"
echo "Running: sudo setcap cap_net_raw,cap_net_admin=eip $PYTHON"
sudo setcap cap_net_raw,cap_net_admin=eip "$PYTHON"
echo "Done. Verify with: getcap $PYTHON"
getcap "$PYTHON" 2>/dev/null || true
echo ""
echo "Now start the Edge collector (no sudo):"
echo "  source .venv/bin/activate"
echo "  EDGE_CAPTURE_INTERFACE=lo PYTHONPATH=. python edge/main.py"
