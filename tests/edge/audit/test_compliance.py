from __future__ import annotations

from pathlib import Path

from edge.audit.compliance import build_compliance_report
from edge.audit.logger import AuditLogger


def test_build_compliance_report(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    controls_path = tmp_path / "controls.yaml"
    controls_path.write_text(
        "\n".join(
            [
                "controls:",
                "  - id: C1",
                "    title: startup/shutdown",
                "    required_actions: [startup, shutdown]",
                "    minimum_events: 2",
            ]
        ),
        encoding="utf-8",
    )

    logger = AuditLogger(log_path=audit_path)
    logger.log("startup", {})
    logger.log("shutdown", {})

    report = build_compliance_report(audit_path, controls_path)
    assert report["hash_chain"]["valid"] is True
    assert report["controls_summary"]["passed_controls"] == 1
    assert report["action_counts"]["startup"] == 1
    assert report["action_counts"]["shutdown"] == 1


def test_build_compliance_report_fails_missing_action(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    controls_path = tmp_path / "controls.yaml"
    controls_path.write_text(
        "\n".join(
            [
                "controls:",
                "  - id: C2",
                "    title: transport enabled",
                "    required_actions: [transport_enabled]",
                "    minimum_events: 1",
            ]
        ),
        encoding="utf-8",
    )

    logger = AuditLogger(log_path=audit_path)
    logger.log("startup", {})

    report = build_compliance_report(audit_path, controls_path)
    assert report["controls_summary"]["failed_controls"] == 1
    assert report["controls"][0]["passed"] is False
