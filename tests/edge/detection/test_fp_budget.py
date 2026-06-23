from __future__ import annotations

from pathlib import Path

from edge.detection.fp_budget import load_fp_budget_profile


def test_load_fp_budget_profile_defaults_when_missing(tmp_path: Path) -> None:
    profile = load_fp_budget_profile(tmp_path / "missing.yaml")
    b = profile.for_rule("MODBUS_WRITE_TO_PLC")
    assert b.max_fp_rate == 0.2
    assert b.max_alerts_per_hour == 200.0


def test_load_fp_budget_profile_reads_family_overrides(tmp_path: Path) -> None:
    p = tmp_path / "fp.yaml"
    p.write_text(
        """
default_max_fp_rate: 0.3
default_max_alerts_per_hour: 500
families:
  MODBUS:
    max_fp_rate: 0.1
    max_alerts_per_hour: 100
""",
        encoding="utf-8",
    )
    profile = load_fp_budget_profile(p)
    mod = profile.for_rule("MODBUS_WRITE_TO_PLC")
    dnp = profile.for_rule("DNP3_IT_TO_OT_CORE")
    assert mod.max_fp_rate == 0.1
    assert mod.max_alerts_per_hour == 100
    assert dnp.max_fp_rate == 0.3
