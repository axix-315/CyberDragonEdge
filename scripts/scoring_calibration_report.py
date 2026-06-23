#!/usr/bin/env python3
"""
Generate L8/L9 telemetry calibration report from security_events.

Optional labels CSV format:
event_id,label
<uuid>,tp|fp|benign|uncertain
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

_project_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_project_root))

try:
    from dotenv import load_dotenv

    load_dotenv(_project_root / ".env")
except ImportError:
    pass

from edge.eventing.calibration import (  # noqa: E402
    calculate_rule_metrics,
    dump_metrics_json,
    fetch_security_events,
    load_labels_csv,
)
from edge.storage.config import PostgresConfig  # noqa: E402


def _args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Build scoring calibration metrics by rule.")
    p.add_argument("--hours", type=int, default=168, help="Lookback window in hours (default: 168)")
    p.add_argument("--limit", type=int, default=10000, help="Max rows to scan (default: 10000)")
    p.add_argument(
        "--labels-csv",
        type=Path,
        default=None,
        help="Optional CSV with columns event_id,label",
    )
    p.add_argument(
        "--out-json",
        type=Path,
        default=Path("data/scoring_calibration_report.json"),
        help="Output JSON report path",
    )
    return p.parse_args()


def main() -> None:
    args = _args()
    cfg = PostgresConfig.from_env()
    labels = load_labels_csv(args.labels_csv)
    samples = fetch_security_events(
        config=cfg,
        hours=max(1, args.hours),
        limit=max(1, args.limit),
        labels_by_event_id=labels,
    )
    metrics = calculate_rule_metrics(samples)
    dump_metrics_json(metrics, args.out_json)

    print(f"Scoring calibration report written: {args.out_json}")
    print(f"Total events analyzed: {len(samples)}")
    print("")
    print("Per-rule summary:")
    for m in metrics:
        print(
            f"- {m.rule_id}: total={m.total} labeled={m.labeled} "
            f"precision={m.tp_precision:.2f} fp_rate={m.fp_rate:.2f} "
            f"avg_conf={m.avg_confidence:.2f} high+critical={m.high_or_critical_rate:.2f}"
        )


if __name__ == "__main__":
    main()
