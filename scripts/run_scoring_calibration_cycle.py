#!/usr/bin/env python3
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Run scoring calibration report + acceptance + advisor in one cycle")
    p.add_argument("--hours", type=int, default=168)
    p.add_argument("--labels-csv", default="data/scoring_labels.csv")
    p.add_argument("--report-json", default="data/scoring_calibration_report.json")
    p.add_argument("--acceptance-yaml", default="config/scoring_acceptance.yaml")
    p.add_argument("--run-advisor", action="store_true")
    return p.parse_args()


def _run(cmd: list[str]) -> None:
    proc = subprocess.run(cmd, check=False)
    if proc.returncode != 0:
        raise SystemExit(proc.returncode)


def main() -> None:
    args = parse_args()
    py = sys.executable
    _run(
        [
            py,
            "scripts/scoring_calibration_report.py",
            "--hours",
            str(args.hours),
            "--labels-csv",
            args.labels_csv,
            "--output-json",
            args.report_json,
        ]
    )
    _run(
        [
            py,
            "scripts/scoring_acceptance_check.py",
            "--hours",
            str(args.hours),
            "--labels-csv",
            args.labels_csv,
            "--acceptance-yaml",
            args.acceptance_yaml,
        ]
    )
    if args.run_advisor:
        _run(
            [
                py,
                "scripts/scoring_tuning_advisor.py",
                "--report-json",
                args.report_json,
                "--acceptance-yaml",
                args.acceptance_yaml,
            ]
        )
    print("Scoring calibration cycle completed.")


if __name__ == "__main__":
    main()
