from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock
import tempfile

from edge.parsers.models import ModbusEvent, Protocol
from edge.transport.batcher import EventBatcher
from edge.transport.client import MtlsTransportClient, TransportError
from edge.transport.config import TransportConfig
from edge.transport.offline_buffer import OfflineEventBuffer


def _config() -> TransportConfig:
    return TransportConfig(
        url="https://test.example.com",
        client_cert_path=Path("/tmp/c.crt"),
        client_key_path=Path("/tmp/c.key"),
        ca_path=None,
        batch_interval_sec=60,
        batch_max_size=2,
        max_retries=1,
        offline_buffer_db_path=Path("/tmp/offline-buffer-test.db"),
        offline_buffer_max_events=100,
        edge_id="00000000-0000-4000-8000-000000000002",
        hmac_signing_secret=None,
        pinned_server_cert_sha256=(),
        core_tenant_id="tenant-demo",
    )


def test_batcher_status_includes_hmac_flag() -> None:
    config = _config()
    mock_client = MagicMock(spec=MtlsTransportClient)
    batcher = EventBatcher(mock_client, config)
    assert batcher.status()["hmac_signing_enabled"] is False
    with_hmac = TransportConfig(
        url=config.url,
        client_cert_path=config.client_cert_path,
        client_key_path=config.client_key_path,
        ca_path=config.ca_path,
        batch_interval_sec=config.batch_interval_sec,
        batch_max_size=config.batch_max_size,
        max_retries=config.max_retries,
        offline_buffer_db_path=config.offline_buffer_db_path,
        offline_buffer_max_events=config.offline_buffer_max_events,
        edge_id=config.edge_id,
        hmac_signing_secret="not-empty",
        pinned_server_cert_sha256=(),
        core_tenant_id=config.core_tenant_id,
    )
    batcher2 = EventBatcher(mock_client, with_hmac)
    assert batcher2.status()["hmac_signing_enabled"] is True
    assert batcher2.status()["tls_pinning_enabled"] is False

    with_pin = TransportConfig(
        url=config.url,
        client_cert_path=config.client_cert_path,
        client_key_path=config.client_key_path,
        ca_path=config.ca_path,
        batch_interval_sec=config.batch_interval_sec,
        batch_max_size=config.batch_max_size,
        max_retries=config.max_retries,
        offline_buffer_db_path=config.offline_buffer_db_path,
        offline_buffer_max_events=config.offline_buffer_max_events,
        edge_id=config.edge_id,
        hmac_signing_secret=None,
        pinned_server_cert_sha256=("a" * 64,),
        core_tenant_id=config.core_tenant_id,
    )
    batcher3 = EventBatcher(mock_client, with_pin)
    assert batcher3.status()["tls_pinning_enabled"] is True
    assert batcher3.status()["tls_pinned_fingerprints_count"] == 1


def test_batcher_flush_sends_batch_and_clears() -> None:
    config = _config()
    mock_client = MagicMock(spec=MtlsTransportClient)
    batcher = EventBatcher(mock_client, config)

    ts = datetime.now(timezone.utc)
    event = ModbusEvent(
        timestamp=ts, src_ip="1.1.1.1", src_port=502, dst_ip="2.2.2.2",
        dst_port=12345, protocol=Protocol.MODBUS, function_code=1,
    )
    batcher.handle_event(event)
    batcher.flush()

    mock_client.send_batch.assert_called_once()
    payload = mock_client.send_batch.call_args[0][0]
    assert len(payload["events"]) == 1
    assert payload["events"][0]["src_ip"] == "1.1.1.1"
    assert payload["events"][0]["protocol"] == "modbus"
    assert payload["tenant_id"] == "tenant-demo"
    assert payload["batch_seq"] == 0


def test_batcher_auto_flush_at_max_size() -> None:
    config = _config()
    mock_client = MagicMock(spec=MtlsTransportClient)
    batcher = EventBatcher(mock_client, config)

    ts = datetime.now(timezone.utc)
    for i in range(3):
        event = ModbusEvent(
            timestamp=ts, src_ip="1.1.1.1", src_port=502, dst_ip="2.2.2.2",
            dst_port=12345, protocol=Protocol.MODBUS, function_code=i,
        )
        batcher.handle_event(event)

    assert mock_client.send_batch.call_count >= 1
    first_payload = mock_client.send_batch.call_args_list[0][0][0]
    assert len(first_payload["events"]) == 2


def test_batcher_buffers_on_send_failure() -> None:
    config = _config()
    mock_client = MagicMock(spec=MtlsTransportClient)
    mock_client.send_batch.side_effect = TransportError("boom")
    with tempfile.TemporaryDirectory() as tmpdir:
        buffer = OfflineEventBuffer(Path(tmpdir) / "buffer.db", max_events=100)
        batcher = EventBatcher(mock_client, config, offline_buffer=buffer)

        ts = datetime.now(timezone.utc)
        event = ModbusEvent(
            timestamp=ts, src_ip="1.1.1.1", src_port=502, dst_ip="2.2.2.2",
            dst_port=12345, protocol=Protocol.MODBUS, function_code=1,
        )
        batcher.handle_event(event)
        try:
            batcher.flush()
        except Exception:
            pass

        assert buffer.count() == 1


def test_batcher_replays_buffered_events_before_live_buffer() -> None:
    config = _config()
    mock_client = MagicMock(spec=MtlsTransportClient)
    with tempfile.TemporaryDirectory() as tmpdir:
        buffer = OfflineEventBuffer(Path(tmpdir) / "buffer.db", max_events=100)
        prebuffered = {
            "event_id": "old-1",
            "timestamp": "2026-01-01T00:00:00+00:00",
            "src_ip": "9.9.9.9",
            "src_port": 1111,
            "dst_ip": "8.8.8.8",
            "dst_port": 2222,
            "protocol": "MODBUS",
        }
        buffer.enqueue_many([prebuffered])
        batcher = EventBatcher(mock_client, config, offline_buffer=buffer)

        ts = datetime.now(timezone.utc)
        event = ModbusEvent(
            timestamp=ts, src_ip="1.1.1.1", src_port=502, dst_ip="2.2.2.2",
            dst_port=12345, protocol=Protocol.MODBUS, function_code=1,
        )
        batcher.handle_event(event)
        batcher.flush()

        payload = mock_client.send_batch.call_args[0][0]
        assert len(payload["events"]) == 2
        assert payload["events"][0]["src_ip"] == "9.9.9.9"
        assert buffer.count() == 0
