from __future__ import annotations

from threading import Lock

from edge.parsers.interfaces import ProtocolEventSink
from edge.parsers.models import ProtocolEvent

from .client import MtlsTransportClient, TransportError
from .config import TransportConfig
from .models import build_batch_payload, event_to_payload
from .offline_buffer import OfflineEventBuffer


class EventBatcher(ProtocolEventSink):
    """
    Buffers protocol events and sends batches via mTLS client.

    Implements ProtocolEventSink. Call flush() periodically or when
    batch size is reached. Fail closed: on send error, batch is not
    cleared (caller may retry or log).
    """

    def __init__(
        self,
        client: MtlsTransportClient,
        config: TransportConfig,
        offline_buffer: OfflineEventBuffer | None = None,
    ) -> None:
        self._client = client
        self._config = config
        self._buffer: list[dict] = []
        self._lock = Lock()
        self._offline_buffer = offline_buffer
        self._batch_seq = 0
        self._batches_sent = 0

    def handle_event(self, event: ProtocolEvent) -> None:
        """Append event to buffer. Call flush() to send."""
        payload = event_to_payload(event)
        with self._lock:
            self._buffer.append(payload)
            if len(self._buffer) >= self._config.batch_max_size:
                self._flush_unsafe()

    def flush(self) -> None:
        """Send current buffer and clear on success. Raises TransportError on failure."""
        with self._lock:
            self._flush_unsafe()

    def _flush_unsafe(self) -> None:
        """Caller must hold _lock."""
        buffered_batch = []
        if self._offline_buffer is not None:
            buffered_batch = self._offline_buffer.dequeue_batch(self._config.batch_max_size)
        if not self._buffer and not buffered_batch:
            return

        combined_events = [item.payload for item in buffered_batch] + list(self._buffer)
        payload = build_batch_payload(
            combined_events,
            tenant_id=self._config.core_tenant_id,
            edge_id=self._config.edge_id,
            batch_seq=self._batch_seq,
        )
        try:
            self._client.send_batch(payload)
        except TransportError:
            if self._offline_buffer is not None:
                self._offline_buffer.enqueue_many(self._buffer)
            raise
        else:
            if self._offline_buffer is not None and buffered_batch:
                self._offline_buffer.ack_many([item.row_id for item in buffered_batch])
            self._buffer = []
            self._batch_seq += 1
            self._batches_sent += 1

    def status(self) -> dict[str, object]:
        cert_days: int | None = None
        if self._config.client_cert_path is not None and self._config.client_cert_path.exists():
            try:
                cert_days = client_cert_days_remaining(self._config.client_cert_path)
            except Exception:
                cert_days = None
        return {
            "in_memory_buffer_count": len(self._buffer),
            "offline_buffer": self._offline_buffer.status() if self._offline_buffer else None,
            "hmac_signing_enabled": self._config.hmac_signing_secret is not None,
            "mtls_enabled": self._config.client_cert_path is not None and self._config.client_key_path is not None,
            "tls_pinning_enabled": len(self._config.pinned_server_cert_sha256) > 0,
            "tls_pinned_fingerprints_count": len(self._config.pinned_server_cert_sha256),
            "cert_days_remaining": cert_days,
            "batches_sent": self._batches_sent,
            "next_batch_seq": self._batch_seq,
            "edge_id": self._config.edge_id,
        }
