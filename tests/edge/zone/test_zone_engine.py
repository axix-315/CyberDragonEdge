from __future__ import annotations

from pathlib import Path

from edge.zone.loader import default_zone_config
from edge.zone.loader import load_zone_config
from edge.zone.mapper import ZoneMapper
from edge.zone.policy import ZonePolicyEngine


def test_zone_mapper_resolves_known_subnets() -> None:
    mapper = ZoneMapper(default_zone_config())

    assert mapper.resolve_zone("172.21.0.10").name == "OT_CORE"
    assert mapper.resolve_zone("192.168.1.50").name == "IT_CORP"
    assert mapper.resolve_zone("8.8.8.8").name == "UNKNOWN"


def test_zone_policy_blocks_it_to_ot_core() -> None:
    policy = ZonePolicyEngine(default_zone_config())

    decision = policy.evaluate("IT_CORP", "OT_CORE")

    assert decision.is_blocked is True
    assert decision.violation is True
    assert decision.reason == "blocked_flow"


def test_zone_policy_allows_ot_dmz_to_ot_core() -> None:
    policy = ZonePolicyEngine(default_zone_config())

    decision = policy.evaluate("OT_DMZ", "OT_CORE")

    assert decision.is_allowed is True
    assert decision.violation is False


def test_load_zone_config_from_yaml(tmp_path: Path) -> None:
    path = tmp_path / "zones.yaml"
    path.write_text(
        """
zones:
  TEST_ZONE:
    cidrs: ["10.1.0.0/24"]
    trust_level: 7
    criticality: LOW
allowed_flows:
  - from: TEST_ZONE
    to: OT_CORE
blocked_flows:
  - from: IT_CORP
    to: TEST_ZONE
""",
        encoding="utf-8",
    )
    cfg = load_zone_config(path)
    assert cfg.zone_cidrs["TEST_ZONE"] == ("10.1.0.0/24",)
    assert cfg.trust_levels["TEST_ZONE"] == 7
    assert cfg.criticality["TEST_ZONE"] == "LOW"
