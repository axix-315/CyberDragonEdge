from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .hashchain import VerificationReport, verify_audit_hash_chain


@dataclass(slots=True, frozen=True)
class ControlResult:
    control_id: str
    title: str
    passed: bool
    matched_actions: dict[str, int]
    required_actions: list[str]
    minimum_events: int


def load_compliance_controls(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        raise FileNotFoundError(f"Compliance controls file not found: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    controls = raw.get("controls", [])
    if not isinstance(controls, list):
        raise ValueError("controls must be a list in compliance controls YAML")
    return controls


def summarize_audit_actions(audit_log_path: Path) -> Counter[str]:
    counts: Counter[str] = Counter()
    if not audit_log_path.exists():
        return counts
    for raw in audit_log_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        action = entry.get("action")
        if isinstance(action, str) and action:
            counts[action] += 1
    return counts


def evaluate_controls(controls: list[dict[str, Any]], action_counts: Counter[str]) -> list[ControlResult]:
    results: list[ControlResult] = []
    for c in controls:
        control_id = str(c.get("id", "")).strip() or "UNSPECIFIED"
        title = str(c.get("title", "")).strip() or "Untitled control"
        required_actions = [str(x) for x in c.get("required_actions", [])]
        minimum_events = int(c.get("minimum_events", 1))
        matched_actions = {a: action_counts.get(a, 0) for a in required_actions}
        observed = sum(matched_actions.values())
        passed = bool(required_actions) and observed >= minimum_events
        results.append(
            ControlResult(
                control_id=control_id,
                title=title,
                passed=passed,
                matched_actions=matched_actions,
                required_actions=required_actions,
                minimum_events=minimum_events,
            )
        )
    return results


def build_compliance_report(
    audit_log_path: Path,
    controls_path: Path,
    allow_legacy_lines: bool = True,
) -> dict[str, Any]:
    controls = load_compliance_controls(controls_path)
    action_counts = summarize_audit_actions(audit_log_path)
    chain_report: VerificationReport = verify_audit_hash_chain(
        audit_log_path,
        allow_legacy_lines=allow_legacy_lines,
    )
    control_results = evaluate_controls(controls, action_counts)
    passed_controls = sum(1 for c in control_results if c.passed)
    return {
        "audit_log_path": str(audit_log_path),
        "controls_path": str(controls_path),
        "hash_chain": {
            "valid": chain_report.valid,
            "total_lines": chain_report.total_lines,
            "chained_lines": chain_report.chained_lines,
            "failures": [
                {"line_number": f.line_number, "code": f.code, "message": f.message}
                for f in chain_report.failures
            ],
        },
        "action_counts": dict(action_counts),
        "controls_summary": {
            "total_controls": len(control_results),
            "passed_controls": passed_controls,
            "failed_controls": len(control_results) - passed_controls,
        },
        "controls": [
            {
                "id": c.control_id,
                "title": c.title,
                "passed": c.passed,
                "required_actions": c.required_actions,
                "minimum_events": c.minimum_events,
                "matched_actions": c.matched_actions,
            }
            for c in control_results
        ],
    }


def dump_compliance_report(report: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
