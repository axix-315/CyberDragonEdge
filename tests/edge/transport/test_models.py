from __future__ import annotations

from datetime import datetime, timezone

from edge.parsers.models import ModbusEvent, Protocol
from edge.transport.models import build_batch_payload, event_to_payload


def test_event_to_payload_modbus() -> None:
    ts = datetime(2025, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    event = ModbusEvent(
        timestamp=ts,
        src_ip="192.168.1.10",
        src_port=12345,
        dst_ip="192.168.1.20",
        dst_port=502,
        protocol=Protocol.MODBUS,
        function_code=3,
    )
    out = event_to_payload(event)
    assert out["timestamp"] == "2025-06-01T12:00:00+00:00"
    assert out["source_ip"] == "192.168.1.10"
    assert out["src_ip"] == "192.168.1.10"
    assert out["dst_port"] == 502
    assert out["protocol"] == "modbus"
    assert out["source_type"] == "modbus"
    assert out["function_code"] == 3
    assert "event_id" in out
    assert isinstance(out["raw"], dict)


def test_build_batch_payload() -> None:
    events = [
        {"timestamp": "2025-06-01T12:00:00+00:00", "protocol": "modbus"},
        {"timestamp": "2025-06-01T12:01:00+00:00", "protocol": "dnp3"},
    ]
    out = build_batch_payload(
        events,
        tenant_id="tenant-demo",
        edge_id="e1",
        batch_seq=7,
    )
    assert out["tenant_id"] == "tenant-demo"
    assert out["edge_id"] == "e1"
    assert out["batch_seq"] == 7
    assert out["events"] == events
