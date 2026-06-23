#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

_project_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_project_root))

from edge.eventing.calibration import calculate_rule_metrics, fetch_security_events, load_labels_csv  # noqa: E402
from edge.storage.config import PostgresConfig  # noqa: E402


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Retune suppression windows using scored telemetry metrics")
    p.add_argument("--hours", type=int, default=168)
    p.add_argument("--limit", type=int, default=5000)
    p.add_argument("--labels-csv", default="data/scoring_labels.csv")
    p.add_argument("--suppression-yaml", default="config/suppression.yaml")
    p.add_argument("--output-yaml", default="config/suppression.tuned.yaml")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    pg = PostgresConfig.from_env()
    labels = load_labels_csv(Path(args.labels_csv))
    samples = fetch_security_events(pg, hours=args.hours, limit=args.limit)
    metrics = calculate_rule_metrics(samples, labels)

    current = yaml.safe_load(Path(args.suppression_yaml).read_text(encoding="utf-8")) or {}
    per_rule = dict(current.get("per_rule_window_seconds", {}) or {})
    changed: dict[str, float] = {}
    for m in metrics:
        window = float(per_rule.get(m.rule_id, current.get("default_window_seconds", 10)))
        if m.false_positive_rate >= 0.30:
            window = min(600.0, window * 1.5)
        elif m.false_positive_rate <= 0.05 and m.labeled_count >= 5:
            window = max(5.0, window * 0.8)
        per_rule[m.rule_id] = round(window, 2)
        changed[m.rule_id] = round(window, 2)

    tuned = {
        "default_window_seconds": float(current.get("default_window_seconds", 10)),
        "per_rule_window_seconds": per_rule,
    }
    out = Path(args.output_yaml)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(yaml.safe_dump(tuned, sort_keys=True), encoding="utf-8")
    print(f"Tuned suppression profile written: {out}")
    print(json.dumps({"updated_rules": changed}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
