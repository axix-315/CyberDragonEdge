from __future__ import annotations

from datetime import datetime, timezone

from edge.parsers.models import Protocol
from edge.session.models import SessionSnapshot
from edge.storage.session_sink import PostgresSessionSink


def test_session_sink_exists_and_accepts_snapshot() -> None:
    snapshot = SessionSnapshot(
        session_id="sess-1",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=40000,
        dst_port=502,
        protocol=Protocol.MODBUS,
        protocol_detail="MODBUS_WRITE",
        operation="WRITE",
        function_code=16,
        register_addr=40001,
        packet_count=2,
        byte_count=32,
        first_seen=datetime.now(timezone.utc),
        last_seen=datetime.now(timezone.utc),
        duration_seconds=1.0,
        flags=("EXCEPTION",),
    )
    assert snapshot.session_id == "sess-1"
    # Construction sanity only; DB roundtrip covered by integration tests when configured.
    assert hasattr(PostgresSessionSink, "handle_session_snapshot")
