#!/bin/bash
# Run the metadata traffic simulator with sudo (so it can bind to ports 22, 80, 443, etc.)
# Uses the project venv Python so no extra packages are required.
cd "$(dirname "$0")/.."
export PYTHONPATH=.
exec sudo .venv/bin/python scripts/simulate_metadata_traffic.py
