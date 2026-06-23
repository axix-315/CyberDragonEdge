from __future__ import annotations

from datetime import datetime, timezone

from edge.fingerprint.models import Asset
from edge.purdue.config import PurdueInferrerConfig
from edge.purdue.inferrer import PurdueInferrer
from edge.purdue.models import PurdueLevel


def _asset(protocols: set[str]) -> Asset:
    ts = datetime.now(timezone.utc)
    return Asset(
        ip="192.168.1.1",
        mac=None,
        vendor=None,
        protocols=frozenset(protocols),
        first_seen=ts,
        last_seen=ts,
    )


def test_infer_modbus_only_returns_level_1() -> None:
    inferrer = PurdueInferrer(PurdueInferrerConfig.default())
    asset = _asset({"MODBUS"})
    assert inferrer.infer(asset) == PurdueLevel.LEVEL_1


def test_infer_dnp3_only_returns_level_1() -> None:
    inferrer = PurdueInferrer(PurdueInferrerConfig.default())
    asset = _asset({"DNP3"})
    assert inferrer.infer(asset) == PurdueLevel.LEVEL_1


def test_infer_opcua_only_returns_level_3() -> None:
    inferrer = PurdueInferrer(PurdueInferrerConfig.default())
    asset = _asset({"OPCUA"})
    assert inferrer.infer(asset) == PurdueLevel.LEVEL_3


def test_infer_multiple_protocols_returns_highest_level() -> None:
    inferrer = PurdueInferrer(PurdueInferrerConfig.default())
    asset = _asset({"MODBUS", "OPCUA"})
    assert inferrer.infer(asset) == PurdueLevel.LEVEL_3


def test_infer_no_protocols_returns_unknown() -> None:
    inferrer = PurdueInferrer(PurdueInferrerConfig.default())
    asset = _asset(set())
    assert inferrer.infer(asset) == PurdueLevel.UNKNOWN


def test_infer_custom_config_uses_provided_mapping() -> None:
    config = PurdueInferrerConfig(
        protocol_levels={"MODBUS": PurdueLevel.LEVEL_2, "DNP3": PurdueLevel.LEVEL_1}
    )
    inferrer = PurdueInferrer(config)
    assert inferrer.infer(_asset({"MODBUS"})) == PurdueLevel.LEVEL_2
    assert inferrer.infer(_asset({"DNP3"})) == PurdueLevel.LEVEL_1
    assert inferrer.infer(_asset({"OPCUA"})) == PurdueLevel.UNKNOWN
