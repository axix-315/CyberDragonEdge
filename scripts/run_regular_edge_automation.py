#!/usr/bin/env python3
from __future__ import annotations

import subprocess
import sys


def _run(cmd: list[str]) -> None:
    proc = subprocess.run(cmd, check=False)
    if proc.returncode != 0:
        raise SystemExit(proc.returncode)


def main() -> None:
    py = sys.executable
    _run([py, "scripts/run_scoring_calibration_cycle.py", "--run-advisor"])
    _run([py, "scripts/retune_suppression_profile.py"])
    _run([py, "scripts/inventory_review_due_report.py"])
    print("Regular edge automation batch completed.")


if __name__ == "__main__":
    main()
