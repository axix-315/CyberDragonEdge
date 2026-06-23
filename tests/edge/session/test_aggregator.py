from __future__ import annotations

from datetime import datetime, timedelta, timezone

from edge.parsers.models import Dnp3Event, ModbusEvent, OpcUaEvent, Protocol
from edge.session.aggregator import SessionAggregator


def _ts(second: int) -> datetime:
    return datetime(2026, 3, 10, 12, 0, second, tzinfo=timezone.utc)


def test_consume_creates_new_session() -> None:
    aggregator = SessionAggregator()
    event = ModbusEvent(
        timestamp=_ts(0),
        src_ip="172.21.0.6",
        src_port=49210,
        dst_ip="172.21.0.2",
        dst_port=502,
        protocol=Protocol.MODBUS,
        function_code=0x10,
        action_type="WRITE",
        object_reference="40001",
    )

    snapshot = aggregator.consume(event)

    assert snapshot.protocol is Protocol.MODBUS
    assert snapshot.protocol_detail == "MODBUS_WRITE"
    assert snapshot.operation == "WRITE"
    assert snapshot.function_code == 0x10
    assert snapshot.register_addr == 40001
    assert snapshot.packet_count == 1
    assert snapshot.byte_count > 0
    assert aggregator.active_count() == 1


def test_consume_updates_existing_session_counters() -> None:
    aggregator = SessionAggregator()
    e1 = ModbusEvent(
        timestamp=_ts(0),
        src_ip="172.21.0.6",
        src_port=49210,
        dst_ip="172.21.0.2",
        dst_port=502,
        protocol=Protocol.MODBUS,
        function_code=0x03,
        action_type="READ",
        object_reference="40001",
    )
    e2 = ModbusEvent(
        timestamp=_ts(2),
        src_ip="172.21.0.6",
        src_port=49210,
        dst_ip="172.21.0.2",
        dst_port=502,
        protocol=Protocol.MODBUS,
        function_code=0x03,
        action_type="READ",
        object_reference="40001",
    )

    s1 = aggregator.consume(e1)
    s2 = aggregator.consume(e2)

    assert s1.session_id == s2.session_id
    assert s2.packet_count == 2
    assert s2.byte_count > s1.byte_count
    assert s2.duration_seconds == 2.0


def test_expire_idle_returns_and_removes_expired_sessions() -> None:
    aggregator = SessionAggregator()
    event = Dnp3Event(
        timestamp=_ts(0),
        src_ip="172.21.0.9",
        src_port=49000,
        dst_ip="172.21.0.3",
        dst_port=20000,
        protocol=Protocol.DNP3,
        function_code=0x05,
        action_type="OPERATE",
        object_group=12,
        variation=1,
    )
    aggregator.consume(event)

    expired = aggregator.expire_idle(now=_ts(31))

    assert len(expired) == 1
    assert expired[0].protocol is Protocol.DNP3
    assert "OBJ_12" in expired[0].flags
    assert "VAR_1" in expired[0].flags
    assert aggregator.active_count() == 0


def test_opcua_flags_and_protocol_detail_are_kept() -> None:
    aggregator = SessionAggregator()
    event = OpcUaEvent(
        timestamp=_ts(0),
        src_ip="172.21.0.20",
        src_port=49300,
        dst_ip="172.21.0.4",
        dst_port=4840,
        protocol=Protocol.OPCUA,
        message_type="OPN",
        action_type="SESSION",
        anonymous_access=True,
    )

    snapshot = aggregator.consume(event)

    assert snapshot.protocol_detail == "OPCUA_SESSION"
    assert "MSG_OPN" in snapshot.flags
    assert "ANONYMOUS_ACCESS" in snapshot.flags


def test_udp_timeout_path_uses_short_timeout() -> None:
    aggregator = SessionAggregator()
    event = ModbusEvent(
        timestamp=_ts(0),
        src_ip="10.10.0.5",
        src_port=0,
        dst_ip="10.10.0.8",
        dst_port=502,
        protocol=Protocol.MODBUS,
        function_code=0x05,
        action_type="WRITE",
    )
    aggregator.consume(event)

    not_yet = aggregator.expire_idle(now=_ts(4))
    expired = aggregator.expire_idle(now=_ts(6))

    assert not not_yet
    assert len(expired) == 1
