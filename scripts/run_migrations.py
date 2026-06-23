#!/usr/bin/env python3
"""
Run PostgreSQL migrations for CyberDragon Edge Collector.

Requires EDGE_DATABASE_URL or EDGE_PG_* (set in .env or environment).
Run from project root: python scripts/run_migrations.py
"""
from __future__ import annotations

import sys
from pathlib import Path

# Project root
_project_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_project_root))

# Load .env from project root if present
try:
    from dotenv import load_dotenv
    load_dotenv(_project_root / ".env")
except ImportError:
    pass

from edge.storage.config import PostgresConfig
from edge.storage.migrate import run_migrations


def main() -> None:
    try:
        config = PostgresConfig.from_env()
    except ValueError as e:
        print(f"Config error: {e}", file=sys.stderr)
        sys.exit(1)
    try:
        run_migrations(config)
    except Exception as e:
        if "password authentication failed" in str(e).lower() or "operationalerror" in type(e).__name__.lower():
            print("Connection failed: wrong password or user.", file=sys.stderr)
            print("", file=sys.stderr)
            print("If you use EDGE_DATABASE_URL in .env, the password is in the URL.", file=sys.stderr)
            print("It must match the PostgreSQL container password.", file=sys.stderr)
            print("", file=sys.stderr)
            print("Fix: use only EDGE_PG_* in .env (no EDGE_DATABASE_URL), then recreate the container:", file=sys.stderr)
            print("  docker compose down -v", file=sys.stderr)
            print("  docker compose up -d postgres", file=sys.stderr)
            print("  python scripts/run_migrations.py", file=sys.stderr)
            sys.exit(1)
        raise
    print("Migrations completed.")


if __name__ == "__main__":
    main()
