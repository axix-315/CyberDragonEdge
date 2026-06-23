from __future__ import annotations

import json
from pathlib import Path

from edge.audit.hashchain import verify_audit_hash_chain
from edge.audit.logger import AuditLogger


def test_verify_audit_hash_chain_valid(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path=p)
    logger.log("startup", {"k": "v"})
    logger.log("shutdown", {})

    report = verify_audit_hash_chain(p)
    assert report.valid is True
    assert report.chained_lines == 2
    assert not report.failures


def test_verify_audit_hash_chain_detects_tamper(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path=p)
    logger.log("startup", {"k": "v"})
    logger.log("shutdown", {})

    lines = p.read_text(encoding="utf-8").splitlines()
    second = json.loads(lines[1])
    second["details"]["tampered"] = True
    lines[1] = json.dumps(second)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")

    report = verify_audit_hash_chain(p)
    assert report.valid is False
    assert any(f.code == "entry_hash_mismatch" for f in report.failures)
