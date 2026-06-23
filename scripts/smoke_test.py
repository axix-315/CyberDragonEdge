#!/usr/bin/env python3
"""
Quick smoke test for core CyberDragon Edge subsystems.
"""
from __future__ import annotations

from pathlib import Path

from dotenv import load_dotenv

from edge.config import EdgeConfig
from edge.detection.engine import RuleEngine
from edge.storage.config import PostgresConfig
from edge.zone.loader import load_zone_config, validate_zone_config


def main() -> None:
    load_dotenv(Path(".env"))

    edge_cfg = EdgeConfig.from_env()
    pg_cfg = PostgresConfig.from_env()
    rules = RuleEngine()
    zone_cfg = load_zone_config(edge_cfg.zones_file_path)
    validate_zone_config(zone_cfg)

    import psycopg

    with psycopg.connect(pg_cfg.connection_string()) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            db_ok = cur.fetchone()[0] == 1

    print("CyberDragon smoke test")
    print(f"- DB connectivity: {'OK' if db_ok else 'FAIL'}")
    print(f"- Rules loaded: {rules.status()['rule_count']}")
    print(f"- Zones loaded: {len(zone_cfg.zone_cidrs)}")
    print(f"- Behavior thresholds: min_samples={edge_cfg.behavior_min_samples}, z={edge_cfg.behavior_z_threshold}")


if __name__ == "__main__":
    main()
