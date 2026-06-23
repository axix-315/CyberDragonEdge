from __future__ import annotations

import json
import tempfile
from pathlib import Path

from edge.audit.logger import AuditLogger
from edge.audit.hashchain import compute_entry_hash


def test_audit_logger_appends_json_to_file() -> None:
    with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False) as f:
        path = Path(f.name)

    logger = AuditLogger(log_path=path)
    logger.log("test_action", {"key": "value"})
    logger.log("second_action")

    lines = path.read_text().strip().splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert first["action"] == "test_action"
    assert first["details"]["key"] == "value"
    assert "timestamp" in first
    assert "prev_hash" in first
    assert "entry_hash" in first
    assert first["entry_hash"] == compute_entry_hash(first)
    second = json.loads(lines[1])
    assert second["action"] == "second_action"
    assert second["prev_hash"] == first["entry_hash"]
    assert second["entry_hash"] == compute_entry_hash(second)


def test_audit_logger_append_only() -> None:
    with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False) as f:
        path = Path(f.name)

    logger1 = AuditLogger(log_path=path)
    logger1.log("first")
    logger1.log("second")

    lines = path.read_text().strip().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["action"] == "first"
    assert json.loads(lines[1])["action"] == "second"
