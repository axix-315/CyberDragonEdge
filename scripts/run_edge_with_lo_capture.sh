#!/bin/bash
# Run Edge collector with loopback capture — use venv Python (do not use sudo).
# If capture fails with "Permission denied", run: sudo setcap cap_net_raw,cap_net_admin=eip .venv/bin/python3
cd "$(dirname "$0")/.."
export EDGE_CAPTURE_INTERFACE=lo
export PYTHONPATH=.
exec .venv/bin/python edge/main.py
