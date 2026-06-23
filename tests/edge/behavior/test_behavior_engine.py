from __future__ import annotations

from datetime import datetime, timedelta, timezone

from edge.behavior.engine import BehaviorEngine
from edge.parsers.models import Protocol
from edge.session.models import SessionSnapshot


def _session(ts: datetime) -> SessionSnapshot:
    return SessionSnapshot(
        session_id="sess-x",
        src_ip="172.21.0.6",
        dst_ip="172.21.0.2",
        src_port=49210,
        dst_port=502,
        protocol=Protocol.MODBUS,
        protocol_detail="MODBUS_READ",
        operation="READ",
        function_code=0x03,
        register_addr=40001,
        packet_count=1,
        byte_count=16,
        first_seen=ts,
        last_seen=ts,
        duration_seconds=0.0,
        flags=(),
    )


def test_behavior_engine_no_anomaly_before_min_samples() -> None:
    engine = BehaviorEngine(min_samples=8, z_threshold=3.0)
    t0 = datetime(2026, 3, 10, 12, 0, 0, tzinfo=timezone.utc)
    hits = []
    for i in range(7):
        hits = engine.evaluate(_session(t0 + timedelta(seconds=i * 10)), t0 + timedelta(seconds=i * 10))
    assert hits == []


def test_behavior_engine_emits_high_polling_anomaly() -> None:
    engine = BehaviorEngine(min_samples=5, z_threshold=1.0)
    t0 = datetime(2026, 3, 10, 12, 0, 0, tzinfo=timezone.utc)

    for i in range(6):
        engine.evaluate(_session(t0 + timedelta(seconds=i * 20)), t0 + timedelta(seconds=i * 20))

    found = False
    for i in range(10):
        hits = engine.evaluate(_session(t0 + timedelta(seconds=120 + i)), t0 + timedelta(seconds=120 + i))
        if any(h.rule_id == "HIGH_POLLING_RATE_ANOMALY" for h in hits):
            found = True

    assert found


def test_behavior_engine_emits_multi_metric_anomaly() -> None:
    engine = BehaviorEngine(min_samples=4, z_threshold=10.0, metric_z_threshold=1.0)
    t0 = datetime(2026, 3, 10, 12, 0, 0, tzinfo=timezone.utc)
    for i in range(6):
        engine.evaluate(_session(t0 + timedelta(seconds=i * 30)), t0 + timedelta(seconds=i * 30))
    noisy = SessionSnapshot(
        session_id="sess-z",
        src_ip="172.21.0.6",
        dst_ip="172.21.0.2",
        src_port=49210,
        dst_port=502,
        protocol=Protocol.MODBUS,
        protocol_detail="MODBUS_WRITE",
        operation="WRITE",
        function_code=0x10,
        register_addr=40001,
        packet_count=50,
        byte_count=5000,
        first_seen=t0,
        last_seen=t0,
        duration_seconds=0.0,
        flags=(),
    )
    hits = engine.evaluate(noisy, t0 + timedelta(seconds=400))
    assert any(h.rule_id.startswith("BEHAVIOR_") for h in hits)
