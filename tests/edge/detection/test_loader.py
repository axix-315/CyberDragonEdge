from __future__ import annotations

from pathlib import Path

from edge.detection.loader import load_rules, load_rules_from_directory, rules_directory_snapshot


def test_load_rules_from_yaml(tmp_path: Path) -> None:
    content = """
rules:
  - id: TEST_RULE
    severity: HIGH
    reason: test reason
    tags: [a, b]
    condition:
      protocol: MODBUS
      operation: WRITE
"""
    path = tmp_path / "rules.yaml"
    path.write_text(content, encoding="utf-8")

    rules = load_rules(path)

    assert len(rules) == 1
    assert rules[0].id == "TEST_RULE"
    assert rules[0].severity == "HIGH"
    assert rules[0].condition["protocol"] == "MODBUS"


def test_load_rules_missing_file_returns_empty(tmp_path: Path) -> None:
    rules = load_rules(tmp_path / "missing.yaml")
    assert rules == []


def test_load_rules_from_directory_merges_files(tmp_path: Path) -> None:
    (tmp_path / "10_modbus.yaml").write_text(
        """
rules:
  - id: RULE_A
    severity: HIGH
    reason: a
    tags: [x]
    condition: { protocol: MODBUS }
""",
        encoding="utf-8",
    )
    (tmp_path / "20_zone.yaml").write_text(
        """
rules:
  - id: RULE_B
    severity: CRITICAL
    reason: b
    tags: [y]
    condition: { src_zone: IT_CORP, dst_zone: OT_CORE }
""",
        encoding="utf-8",
    )

    rules = load_rules_from_directory(tmp_path)
    ids = {r.id for r in rules}
    assert ids == {"RULE_A", "RULE_B"}


def test_rules_directory_snapshot_changes_on_update(tmp_path: Path) -> None:
    path = tmp_path / "rules.yaml"
    path.write_text("rules: []\n", encoding="utf-8")
    snap1 = rules_directory_snapshot(tmp_path)

    path.write_text("rules:\n  - id: X\n", encoding="utf-8")
    snap2 = rules_directory_snapshot(tmp_path)

    assert snap1 != snap2
