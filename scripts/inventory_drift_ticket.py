#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import yaml


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Generate inventory drift ticket artifact")
    p.add_argument("--inventory-yaml", default="config/asset_inventory.yaml")
    p.add_argument("--observed-assets-json", required=True)
    p.add_argument("--output-json", default="data/inventory_drift_ticket.json")
    return p.parse_args()


def _key(item: dict[str, object]) -> str:
    ip = str(item.get("ip") or "").strip()
    mac = str(item.get("mac") or "").strip().lower()
    return f"{ip}|{mac}"


def main() -> None:
    args = parse_args()
    inventory_raw = yaml.safe_load(Path(args.inventory_yaml).read_text(encoding="utf-8")) or {}
    inventory = [x for x in inventory_raw.get("assets", []) if isinstance(x, dict)]
    observed = json.loads(Path(args.observed_assets_json).read_text(encoding="utf-8"))
    observed_items = [x for x in observed.get("items", []) if isinstance(x, dict)]

    inv_map = {_key(item): item for item in inventory}
    obs_map = {_key(item): item for item in observed_items}
    added = sorted(set(obs_map) - set(inv_map))
    missing = sorted(set(inv_map) - set(obs_map))
    changed: list[dict[str, object]] = []
    for k in sorted(set(inv_map) & set(obs_map)):
        inv = inv_map[k]
        obs = obs_map[k]
        deltas: dict[str, object] = {}
        for field in ("role", "criticality", "model_hint", "firmware_hint"):
            inv_v = inv.get(field)
            obs_v = obs.get(field)
            if obs_v is not None and inv_v != obs_v:
                deltas[field] = {"inventory": inv_v, "observed": obs_v}
        if deltas:
            changed.append({"asset_key": k, "deltas": deltas, "owner": inv.get("owner"), "reviewer": inv.get("reviewer")})

    ticket = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "added_assets": len(added),
            "missing_assets": len(missing),
            "changed_assets": len(changed),
        },
        "added_assets": [obs_map[k] for k in added],
        "missing_assets": [inv_map[k] for k in missing],
        "changed_assets": changed,
        "recommended_action": "Create/Update approval tickets for added/changed assets and re-approve inventory entries.",
    }
    out = Path(args.output_json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(ticket, indent=2, sort_keys=True), encoding="utf-8")
    print(f"Inventory drift ticket artifact written: {out}")


if __name__ == "__main__":
    main()
