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

from edge.audit.compliance import build_compliance_report, dump_compliance_report  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate compliance mapping report from audit evidence")
    parser.add_argument("--audit-log", default="logs/audit.jsonl", help="Path to audit JSONL log")
    parser.add_argument(
        "--controls-yaml",
        default="config/compliance_controls.yaml",
        help="Path to compliance control mapping YAML",
    )
    parser.add_argument(
        "--output-json",
        default="data/compliance_report.json",
        help="Output JSON report path",
    )
    parser.add_argument(
        "--strict-hash-chain",
        action="store_true",
        help="Fail report generation if any legacy audit lines exist",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    report = build_compliance_report(
        audit_log_path=Path(args.audit_log),
        controls_path=Path(args.controls_yaml),
        allow_legacy_lines=not args.strict_hash_chain,
    )
    dump_compliance_report(report, Path(args.output_json))
    summary = report["controls_summary"]
    chain = report["hash_chain"]
    print(
        f"Compliance report generated: {args.output_json} | "
        f"controls={summary['passed_controls']}/{summary['total_controls']} passed | "
        f"hash_chain_valid={chain['valid']}"
    )
    if not chain["valid"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
