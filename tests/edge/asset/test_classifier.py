from __future__ import annotations

from datetime import datetime, timezone

from edge.asset.classifier import AssetRoleClassifier
from edge.parsers.models import Protocol
from edge.session.models import SessionSnapshot


def _session(protocol: Protocol, src_port: int, dst_port: int, operation: str | None = None) -> SessionSnapshot:
    ts = datetime(2026, 4, 18, 10, 0, 0, tzinfo=timezone.utc)
    return SessionSnapshot(
        session_id="s1",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        protocol_detail=f"{protocol.value}_{operation or 'EVENT'}",
        operation=operation,
        function_code=16 if protocol is Protocol.MODBUS else None,
        register_addr=40001 if protocol is Protocol.MODBUS else None,
        packet_count=1,
        byte_count=64,
        first_seen=ts,
        last_seen=ts,
        duration_seconds=0.0,
        flags=(),
    )


def test_session_level_inference_prefers_plc_for_modbus_write() -> None:
    c = AssetRoleClassifier()
    s = _session(Protocol.MODBUS, src_port=35000, dst_port=502, operation="WRITE")
    assert c.infer_destination_role(s) == "PLC"
    assert c.infer_destination_confidence(s) >= 0.95


def test_observation_level_inference_promotes_eng_workstation() -> None:
    c = AssetRoleClassifier()
    ip = "192.168.1.10"
    c.observe_endpoint(ip=ip, protocol_name="MODBUS", observed_port=34000, is_destination=False, operation="WRITE")
    c.observe_endpoint(ip=ip, protocol_name="DNP3", observed_port=34001, is_destination=False, operation=None)
    role, conf = c.infer_role_for_endpoint(ip)
    assert role == "ENG_WORKSTATION"
    assert conf >= 0.7
