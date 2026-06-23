#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import yaml


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Report inventory entries due for review")
    p.add_argument("--inventory-yaml", default="config/asset_inventory.yaml")
    p.add_argument("--within-days", type=int, default=14)
    p.add_argument("--output-json", default="data/inventory_review_due.json")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    raw = yaml.safe_load(Path(args.inventory_yaml).read_text(encoding="utf-8")) or {}
    assets = raw.get("assets", [])
    now = datetime.now(timezone.utc)
    due: list[dict[str, object]] = []
    for item in assets:
        if not isinstance(item, dict):
            continue
        due_raw = str(item.get("review_due_at", "")).strip()
        if not due_raw:
            continue
        try:
            due_at = datetime.fromisoformat(due_raw.replace("Z", "+00:00"))
        except ValueError:
            continue
        if due_at.tzinfo is None:
            due_at = due_at.replace(tzinfo=timezone.utc)
        days = (due_at - now).days
        if days <= args.within_days:
            due.append(
                {
                    "ip": item.get("ip"),
                    "mac": item.get("mac"),
                    "owner": item.get("owner"),
                    "reviewer": item.get("reviewer"),
                    "review_due_at": due_at.isoformat(),
                    "days_until_due": days,
                    "approval_ticket": item.get("approval_ticket"),
                }
            )
    out = Path(args.output_json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"due_count": len(due), "items": due}, indent=2, sort_keys=True), encoding="utf-8")
    print(f"Inventory review due report written: {out} (count={len(due)})")


if __name__ == "__main__":
    main()
