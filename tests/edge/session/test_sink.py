from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from edge.detection.suppression import SuppressionConfig
from edge.parsers.models import ModbusEvent, Protocol
from edge.session.sink import SessionSink


class _CollectingSecurityEventSink:
    def __init__(self) -> None:
        self.events = []

    def handle_security_event(self, event: object) -> None:
        self.events.append(event)


class _CollectingSessionStoreSink:
    def __init__(self) -> None:
        self.snapshots = []
        self.expired = []

    def handle_session_snapshot(self, snapshot: object) -> None:
        self.snapshots.append(snapshot)

    def handle_session_expired(self, snapshot: object) -> None:
        self.expired.append(snapshot)


def _modbus_event(ts: datetime) -> ModbusEvent:
    return ModbusEvent(
        timestamp=ts,
        src_ip="172.21.0.6",
        src_port=49210,
        dst_ip="172.21.0.2",
        dst_port=502,
        protocol=Protocol.MODBUS,
        function_code=0x10,
        action_type="WRITE",
        object_reference="40001",
    )


def test_session_sink_tracks_last_snapshot() -> None:
    sec_sink = _CollectingSecurityEventSink()
    sink = SessionSink(
        logger=logging.getLogger("test.session.sink"),
        security_event_sink=sec_sink,
    )
    ts = datetime(2026, 3, 10, 12, 0, 0, tzinfo=timezone.utc)

    sink.handle_event(_modbus_event(ts))

    assert sink.last_snapshot is not None
    assert sink.last_snapshot.protocol_detail == "MODBUS_WRITE"
    assert sink.last_snapshot.packet_count == 1
    assert len(sink.last_hits) == 1
    assert sink.last_hits[0].rule_id == "MODBUS_WRITE_TO_PLC"
    assert len(sink.last_security_events) == 1
    assert len(sec_sink.events) == 1


def test_session_sink_expires_idle_sessions() -> None:
    sink = SessionSink(logger=logging.getLogger("test.session.sink"))
    t0 = datetime(2026, 3, 10, 12, 0, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 3, 10, 12, 0, 31, tzinfo=timezone.utc)

    sink.handle_event(_modbus_event(t0))
    sink.flush_idle(now=t1)

    assert len(sink.last_expired) == 1
    assert sink.last_expired[0].packet_count == 1


def test_session_sink_deduplicates_rule_hits_within_window() -> None:
    sec_sink = _CollectingSecurityEventSink()
    sink = SessionSink(
        logger=logging.getLogger("test.session.sink"),
        security_event_sink=sec_sink,
        dedup_window=timedelta(seconds=30),
    )
    t0 = datetime(2026, 3, 10, 12, 0, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 3, 10, 12, 0, 5, tzinfo=timezone.utc)

    sink.handle_event(_modbus_event(t0))
    sink.handle_event(_modbus_event(t1))

    assert len(sec_sink.events) == 1


def test_session_sink_behavior_hits_are_normalized() -> None:
    sec_sink = _CollectingSecurityEventSink()
    sink = SessionSink(
        logger=logging.getLogger("test.session.sink"),
        security_event_sink=sec_sink,
    )
    sink.behavior_engine.min_samples = 3
    sink.behavior_engine.z_threshold = 1.0
    start = datetime(2026, 3, 10, 12, 0, 0, tzinfo=timezone.utc)

    # build baseline
    sink.handle_event(_modbus_event(start))
    sink.handle_event(_modbus_event(start + timedelta(seconds=20)))
    sink.handle_event(_modbus_event(start + timedelta(seconds=40)))
    # burst
    for i in range(5):
        sink.handle_event(_modbus_event(start + timedelta(seconds=60 + i)))

    assert any(getattr(e, "rule_id", "") == "HIGH_POLLING_RATE_ANOMALY" for e in sec_sink.events)


def test_session_sink_persists_snapshots_and_expired() -> None:
    sec_sink = _CollectingSecurityEventSink()
    session_store = _CollectingSessionStoreSink()
    sink = SessionSink(
        logger=logging.getLogger("test.session.sink"),
        security_event_sink=sec_sink,
        session_store_sink=session_store,
    )
    t0 = datetime(2026, 3, 10, 12, 0, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 3, 10, 12, 0, 1, tzinfo=timezone.utc)
    t_expire = datetime(2026, 3, 10, 12, 0, 32, tzinfo=timezone.utc)

    sink.handle_event(_modbus_event(t0))
    sink.handle_event(_modbus_event(t1))
    sink.flush_idle(now=t_expire)

    assert len(session_store.snapshots) >= 2
    assert len(sink.last_expired) >= 1


def test_session_sink_per_rule_suppression_overrides_default() -> None:
    sec_sink = _CollectingSecurityEventSink()
    sink = SessionSink(
        logger=logging.getLogger("test.session.sink"),
        security_event_sink=sec_sink,
        suppression_config=SuppressionConfig(
            default_window_seconds=30.0,
            per_rule_window_seconds={"MODBUS_WRITE_TO_PLC": 1.0},
        ),
    )
    t0 = datetime(2026, 3, 10, 12, 0, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 3, 10, 12, 0, 2, tzinfo=timezone.utc)

    sink.handle_event(_modbus_event(t0))
    sink.handle_event(_modbus_event(t1))

    assert len(sec_sink.events) == 2
