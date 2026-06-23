from __future__ import annotations

from pathlib import Path

from edge.detection.suppression import load_suppression_config


def test_load_suppression_defaults_when_missing(tmp_path: Path) -> None:
    cfg = load_suppression_config(tmp_path / "missing.yaml")
    assert cfg.default_window_seconds == 10.0
    assert cfg.rule_window_seconds("UNKNOWN") == 10.0


def test_load_suppression_per_rule_overrides(tmp_path: Path) -> None:
    path = tmp_path / "suppression.yaml"
    path.write_text(
        """
default_window_seconds: 5
per_rule_window_seconds:
  RULE_A: 60
  RULE_B: 30
""",
        encoding="utf-8",
    )
    cfg = load_suppression_config(path)
    assert cfg.default_window_seconds == 5.0
    assert cfg.rule_window_seconds("RULE_A") == 60.0
    assert cfg.rule_window_seconds("RULE_B") == 30.0
    assert cfg.rule_window_seconds("OTHER") == 5.0
