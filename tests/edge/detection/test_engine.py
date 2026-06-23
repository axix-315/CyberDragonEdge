from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path

from edge.detection.engine import RuleEngine
from edge.parsers.models import Protocol
from edge.session.models import SessionSnapshot
from edge.zone.models import ZoneContext, ZoneDecision


def _session(operation: str | None, dst_port: int, protocol: Protocol = Protocol.MODBUS) -> SessionSnapshot:
    ts = datetime(2026, 3, 10, 12, 0, 0, tzinfo=timezone.utc)
    return SessionSnapshot(
        session_id="sess-1",
        src_ip="172.21.0.6",
        dst_ip="172.21.0.2",
        src_port=49210,
        dst_port=dst_port,
        protocol=protocol,
        protocol_detail=f"{protocol.value}_{operation or 'EVENT'}",
        operation=operation,
        function_code=0x10,
        register_addr=40001,
        packet_count=4,
        byte_count=64,
        first_seen=ts,
        last_seen=ts,
        duration_seconds=0.0,
        flags=(),
    )


def test_modbus_write_to_plc_rule_hits() -> None:
    engine = RuleEngine()
    zone_context = ZoneContext(
        source_zone="OT_CORE",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="OT_CORE",
            destination_zone="OT_CORE",
            is_allowed=True,
            is_blocked=False,
            violation=False,
            reason="same_zone",
        ),
    )

    hits = engine.evaluate(_session(operation="WRITE", dst_port=502), zone_context)

    assert len(hits) == 1
    assert hits[0].rule_id == "MODBUS_WRITE_TO_PLC"
    assert hits[0].severity == "HIGH"
    assert hits[0].evidence["dst_role"] == "PLC"


def test_modbus_read_does_not_hit() -> None:
    engine = RuleEngine()
    zone_context = ZoneContext(
        source_zone="OT_CORE",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="OT_CORE",
            destination_zone="OT_CORE",
            is_allowed=True,
            is_blocked=False,
            violation=False,
            reason="same_zone",
        ),
    )

    hits = engine.evaluate(_session(operation="READ", dst_port=502), zone_context)

    assert hits == []


def test_modbus_write_non_plc_port_does_not_hit() -> None:
    engine = RuleEngine()
    zone_context = ZoneContext(
        source_zone="OT_CORE",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="OT_CORE",
            destination_zone="OT_CORE",
            is_allowed=True,
            is_blocked=False,
            violation=False,
            reason="same_zone",
        ),
    )

    hits = engine.evaluate(_session(operation="WRITE", dst_port=1502), zone_context)

    assert hits == []


def test_cross_zone_it_to_ot_core_hits_critical() -> None:
    engine = RuleEngine()
    zone_context = ZoneContext(
        source_zone="IT_CORP",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="IT_CORP",
            destination_zone="OT_CORE",
            is_allowed=False,
            is_blocked=True,
            violation=True,
            reason="blocked_flow",
        ),
    )

    hits = engine.evaluate(_session(operation="READ", dst_port=502), zone_context)

    assert any(h.rule_id == "CROSS_ZONE_IT_TO_OT_CORE" and h.severity == "CRITICAL" for h in hits)
    assert any(h.rule_id == "ANY_BLOCKED_ZONE_FLOW" for h in hits)


def test_modbus_write_from_it_corp_hits() -> None:
    engine = RuleEngine()
    zone_context = ZoneContext(
        source_zone="IT_CORP",
        destination_zone="OT_DMZ",
        decision=ZoneDecision(
            source_zone="IT_CORP",
            destination_zone="OT_DMZ",
            is_allowed=True,
            is_blocked=False,
            violation=False,
            reason="allowed_flow",
        ),
    )

    hits = engine.evaluate(_session(operation="WRITE", dst_port=502), zone_context)
    assert any(h.rule_id == "MODBUS_WRITE_FROM_IT_CORP" for h in hits)


def test_dnp3_blocked_cross_zone_hits() -> None:
    engine = RuleEngine()
    zone_context = ZoneContext(
        source_zone="IT_CORP",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="IT_CORP",
            destination_zone="OT_CORE",
            is_allowed=False,
            is_blocked=True,
            violation=True,
            reason="blocked_flow",
        ),
    )

    hits = engine.evaluate(_session(operation=None, dst_port=20000, protocol=Protocol.DNP3), zone_context)
    assert any(h.rule_id == "DNP3_BLOCKED_CROSS_ZONE" for h in hits)
    assert any(h.rule_id == "DNP3_IT_TO_OT_CORE" for h in hits)


def test_opcua_blocked_cross_zone_hits() -> None:
    engine = RuleEngine()
    zone_context = ZoneContext(
        source_zone="IT_CORP",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="IT_CORP",
            destination_zone="OT_CORE",
            is_allowed=False,
            is_blocked=True,
            violation=True,
            reason="blocked_flow",
        ),
    )

    hits = engine.evaluate(_session(operation=None, dst_port=4840, protocol=Protocol.OPCUA), zone_context)
    assert any(h.rule_id == "OPCUA_BLOCKED_CROSS_ZONE" for h in hits)
    assert any(h.rule_id == "OPCUA_IT_TO_OT_CORE" for h in hits)
    assert any(h.rule_id == "OPCUA_BLOCKED_FLOW_TUNED" for h in hits)


def test_iot_to_ot_core_protocol_rules_hit() -> None:
    engine = RuleEngine()
    zone_context = ZoneContext(
        source_zone="IOT",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="IOT",
            destination_zone="OT_CORE",
            is_allowed=False,
            is_blocked=True,
            violation=True,
            reason="blocked_flow",
        ),
    )
    modbus_hits = engine.evaluate(_session(operation="READ", dst_port=502, protocol=Protocol.MODBUS), zone_context)
    dnp3_hits = engine.evaluate(_session(operation=None, dst_port=20000, protocol=Protocol.DNP3), zone_context)
    opcua_hits = engine.evaluate(_session(operation=None, dst_port=4840, protocol=Protocol.OPCUA), zone_context)
    assert any(h.rule_id == "MODBUS_IOT_TO_OT_CORE" for h in modbus_hits)
    assert any(h.rule_id == "DNP3_IOT_TO_OT_CORE" for h in dnp3_hits)
    assert any(h.rule_id == "OPCUA_IOT_TO_OT_CORE" for h in opcua_hits)


def test_modbus_write_ot_dmz_to_ot_core_hits() -> None:
    engine = RuleEngine()
    zone_context = ZoneContext(
        source_zone="OT_DMZ",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="OT_DMZ",
            destination_zone="OT_CORE",
            is_allowed=True,
            is_blocked=False,
            violation=False,
            reason="allowed_flow",
        ),
    )
    hits = engine.evaluate(_session(operation="WRITE", dst_port=502, protocol=Protocol.MODBUS), zone_context)
    assert any(h.rule_id == "MODBUS_WRITE_OT_DMZ_TO_OT_CORE" for h in hits)


def test_dnp3_blocked_to_ot_core_tuned_hits() -> None:
    engine = RuleEngine()
    zone_context = ZoneContext(
        source_zone="IOT",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="IOT",
            destination_zone="OT_CORE",
            is_allowed=False,
            is_blocked=True,
            violation=True,
            reason="blocked_flow",
        ),
    )
    hits = engine.evaluate(_session(operation=None, dst_port=20000, protocol=Protocol.DNP3), zone_context)
    assert any(h.rule_id == "DNP3_BLOCKED_TO_OT_CORE_TUNED" for h in hits)


def test_v4_zone_pack_rules_hit() -> None:
    engine = RuleEngine()
    zone_it_dmz = ZoneContext(
        source_zone="IT_CORP",
        destination_zone="OT_DMZ",
        decision=ZoneDecision(
            source_zone="IT_CORP",
            destination_zone="OT_DMZ",
            is_allowed=True,
            is_blocked=False,
            violation=False,
            reason="allowed_flow",
        ),
    )
    zone_dmz_core = ZoneContext(
        source_zone="OT_DMZ",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="OT_DMZ",
            destination_zone="OT_CORE",
            is_allowed=True,
            is_blocked=False,
            violation=False,
            reason="allowed_flow",
        ),
    )
    modbus_hits = engine.evaluate(_session(operation="READ", dst_port=502, protocol=Protocol.MODBUS), zone_it_dmz)
    opcua_hits = engine.evaluate(_session(operation=None, dst_port=4840, protocol=Protocol.OPCUA), zone_it_dmz)
    dnp3_hits = engine.evaluate(_session(operation=None, dst_port=20000, protocol=Protocol.DNP3), zone_dmz_core)
    assert any(h.rule_id == "MODBUS_IT_TO_OT_DMZ" for h in modbus_hits)
    assert any(h.rule_id == "OPCUA_IT_TO_OT_DMZ" for h in opcua_hits)
    assert any(h.rule_id == "DNP3_OT_DMZ_TO_OT_CORE" for h in dnp3_hits)


def test_rule_engine_hot_reloads_rules(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    rule_file = rules_dir / "modbus.yaml"
    rule_file.write_text(
        """
rules:
  - id: MODBUS_WRITE_TO_PLC
    severity: HIGH
    reason: initial
    tags: [ics]
    condition:
      protocol: MODBUS
      operation: WRITE
      dst_role: PLC
""",
        encoding="utf-8",
    )

    engine = RuleEngine(rules_dir=rules_dir, rules_path=rules_dir / "missing.yaml")
    zone_context = ZoneContext(
        source_zone="OT_CORE",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="OT_CORE",
            destination_zone="OT_CORE",
            is_allowed=True,
            is_blocked=False,
            violation=False,
            reason="same_zone",
        ),
    )
    first = engine.evaluate(_session(operation="WRITE", dst_port=502), zone_context)
    assert first[0].severity == "HIGH"

    time.sleep(0.01)
    rule_file.write_text(
        """
rules:
  - id: MODBUS_WRITE_TO_PLC
    severity: CRITICAL
    reason: updated
    tags: [ics]
    condition:
      protocol: MODBUS
      operation: WRITE
      dst_role: PLC
""",
        encoding="utf-8",
    )
    second = engine.evaluate(_session(operation="WRITE", dst_port=502), zone_context)
    assert second[0].severity == "CRITICAL"
