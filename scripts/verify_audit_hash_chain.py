#!/usr/bin/env python3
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

from edge.audit.hashchain import verify_audit_hash_chain  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify tamper-evident audit hash chain")
    parser.add_argument(
        "--audit-log",
        default="logs/audit.jsonl",
        help="Path to audit JSONL log",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail if any legacy line (missing hash fields) is present",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    report = verify_audit_hash_chain(
        Path(args.audit_log),
        allow_legacy_lines=not args.strict,
    )
    print(
        f"Hash chain check: valid={report.valid} total_lines={report.total_lines} "
        f"chained_lines={report.chained_lines}"
    )
    if report.failures:
        for f in report.failures:
            print(f"- line={f.line_number} code={f.code}: {f.message}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
