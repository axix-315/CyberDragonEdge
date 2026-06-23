from __future__ import annotations

from pathlib import Path

from edge.eventing.profile import load_scoring_profile


def test_load_scoring_profile_defaults_when_missing(tmp_path: Path) -> None:
    p = tmp_path / "missing.yaml"
    profile = load_scoring_profile(p)
    assert profile.confidence.base_min == 0.1
    assert profile.severity.zone_violation_floor == "HIGH"


def test_load_scoring_profile_from_yaml(tmp_path: Path) -> None:
    p = tmp_path / "scoring.yaml"
    p.write_text(
        """
confidence:
  base_min: 0.2
  base_max: 0.95
  zone_violation_boost: 0.08
  tagged_risk_boost: 0.02
  critical_asset_boost: 0.01
  boosted_tags: [policy]
severity:
  zone_violation_floor: CRITICAL
  confidence_promote_threshold: 0.9
  confidence_demote_threshold: 0.4
  criticality_escalation:
    LOW: MEDIUM
""",
        encoding="utf-8",
    )
    profile = load_scoring_profile(p)
    assert profile.confidence.base_min == 0.2
    assert profile.confidence.base_max == 0.95
    assert profile.confidence.boosted_tags == ("policy",)
    assert profile.severity.zone_violation_floor == "CRITICAL"
    assert profile.severity.criticality_escalation["LOW"] == "MEDIUM"
