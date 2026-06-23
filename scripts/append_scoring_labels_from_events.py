#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path

from edge.eventing.calibration import fetch_security_events, load_labels_csv
from edge.storage.config import PostgresConfig


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Append unlabeled security event IDs to labels CSV")
    p.add_argument("--hours", type=int, default=24)
    p.add_argument("--limit", type=int, default=1000)
    p.add_argument("--labels-csv", default="data/scoring_labels.csv")
    p.add_argument("--default-label", default="uncertain", choices=["tp", "fp", "benign", "uncertain"])
    return p.parse_args()


def main() -> None:
    args = parse_args()
    labels_path = Path(args.labels_csv)
    existing = load_labels_csv(labels_path) if labels_path.exists() else {}
    samples = fetch_security_events(PostgresConfig.from_env(), hours=args.hours, limit=args.limit)
    to_add = [s for s in samples if s.event_id not in existing]
    labels_path.parent.mkdir(parents=True, exist_ok=True)
    if not labels_path.exists():
        labels_path.write_text("event_id,label\n", encoding="utf-8")
    with labels_path.open("a", encoding="utf-8") as f:
        for s in to_add:
            f.write(f"{s.event_id},{args.default_label}\n")
    print(f"Appended {len(to_add)} unlabeled events to {labels_path}")


if __name__ == "__main__":
    main()
