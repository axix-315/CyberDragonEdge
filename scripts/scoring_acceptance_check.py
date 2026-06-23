#!/usr/bin/env python3
"""
Validate rule-level scoring acceptance criteria from telemetry.

Acceptance file schema:
defaults:
  min_labeled: 5
  min_tp_precision: 0.80
  max_fp_rate: 0.20
  min_avg_confidence_tp: 0.75
  min_high_or_critical_rate: 0.40
rules:
  MODBUS_WRITE_TO_PLC:
    min_tp_precision: 0.90
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

_project_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_project_root))

try:
    from dotenv import load_dotenv

    load_dotenv(_project_root / ".env")
except ImportError:
    pass

from edge.eventing.calibration import calculate_rule_metrics, fetch_security_events, load_labels_csv  # noqa: E402
from edge.storage.config import PostgresConfig  # noqa: E402


def _args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Check scoring acceptance criteria.")
    p.add_argument("--hours", type=int, default=168, help="Lookback window in hours")
    p.add_argument("--limit", type=int, default=10000, help="Max rows to scan")
    p.add_argument(
        "--labels-csv",
        type=Path,
        default=Path("data/scoring_labels.csv"),
        help="CSV with columns event_id,label",
    )
    p.add_argument(
        "--acceptance-yaml",
        type=Path,
        default=Path("config/scoring_acceptance.yaml"),
        help="Acceptance criteria config path",
    )
    return p.parse_args()


def _f(raw: dict, key: str, default: float) -> float:
    return float(raw.get(key, default))


def _i(raw: dict, key: str, default: int) -> int:
    return int(raw.get(key, default))


def evaluate_rule_failures(metrics: list, defaults: dict, per_rule: dict) -> list[str]:
    by_rule = {m.rule_id: m for m in metrics}
    failures: list[str] = []
    for rule_id, conf in per_rule.items():
        m = by_rule.get(rule_id)
        if m is None:
            failures.append(f"{rule_id}: no events in lookback")
            continue
        min_labeled = _i(conf, "min_labeled", _i(defaults, "min_labeled", 5))
        min_tp_precision = _f(conf, "min_tp_precision", _f(defaults, "min_tp_precision", 0.80))
        max_fp_rate = _f(conf, "max_fp_rate", _f(defaults, "max_fp_rate", 0.20))
        min_avg_conf_tp = _f(conf, "min_avg_confidence_tp", _f(defaults, "min_avg_confidence_tp", 0.75))
        min_high_or_critical = _f(
            conf,
            "min_high_or_critical_rate",
            _f(defaults, "min_high_or_critical_rate", 0.40),
        )
        if m.labeled < min_labeled:
            failures.append(f"{rule_id}: labeled={m.labeled} < min_labeled={min_labeled}")
        if m.tp_precision < min_tp_precision:
            failures.append(f"{rule_id}: tp_precision={m.tp_precision:.2f} < {min_tp_precision:.2f}")
        if m.fp_rate > max_fp_rate:
            failures.append(f"{rule_id}: fp_rate={m.fp_rate:.2f} > {max_fp_rate:.2f}")
        if m.avg_confidence_tp < min_avg_conf_tp:
            failures.append(f"{rule_id}: avg_conf_tp={m.avg_confidence_tp:.2f} < {min_avg_conf_tp:.2f}")
        if m.high_or_critical_rate < min_high_or_critical:
            failures.append(
                f"{rule_id}: high_or_critical_rate={m.high_or_critical_rate:.2f} < {min_high_or_critical:.2f}"
            )
    return failures


def main() -> None:
    args = _args()
    if not args.acceptance_yaml.exists():
        raise SystemExit(f"Acceptance file not found: {args.acceptance_yaml}")
    acceptance = yaml.safe_load(args.acceptance_yaml.read_text(encoding="utf-8")) or {}
    defaults = acceptance.get("defaults", {}) if isinstance(acceptance, dict) else {}
    per_rule = acceptance.get("rules", {}) if isinstance(acceptance, dict) else {}

    cfg = PostgresConfig.from_env()
    labels = load_labels_csv(args.labels_csv)
    samples = fetch_security_events(
        config=cfg,
        hours=max(1, args.hours),
        limit=max(1, args.limit),
        labels_by_event_id=labels,
    )
    metrics = calculate_rule_metrics(samples)
    failures = evaluate_rule_failures(metrics, defaults, per_rule)

    if failures:
        print("Scoring acceptance FAILED:")
        for f in failures:
            print(f"- {f}")
        raise SystemExit(1)

    print("Scoring acceptance PASSED")


if __name__ == "__main__":
    main()
