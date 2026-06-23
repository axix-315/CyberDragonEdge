from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
import requests

from edge.transport.client import MtlsTransportClient, TransportError
from edge.transport.config import TransportConfig
from edge.transport.signing import (
    canonical_batch_body_bytes,
    compute_hmac_sha256_hex,
    format_signature_header,
    parse_signature_header,
)


def _edge_cfg(
    *,
    url: str = "https://backend.test/ingest",
    client_cert_path: Path | None = Path("/tmp/client.crt"),
    client_key_path: Path | None = Path("/tmp/client.key"),
    ca_path: Path | None = Path("/tmp/ca.crt"),
    batch_interval_sec: int = 60,
    batch_max_size: int = 100,
    max_retries: int = 2,
    offline_buffer_db_path: Path = Path("/tmp/offline-buffer.db"),
    offline_buffer_max_events: int = 5000,
    edge_id: str = "00000000-0000-4000-8000-000000000001",
    hmac_signing_secret: str | None = None,
    pinned_server_cert_sha256: tuple[str, ...] = (),
    core_tenant_id: str = "tenant-demo",
) -> TransportConfig:
    return TransportConfig(
        url=url,
        client_cert_path=client_cert_path,
        client_key_path=client_key_path,
        ca_path=ca_path,
        batch_interval_sec=batch_interval_sec,
        batch_max_size=batch_max_size,
        max_retries=max_retries,
        offline_buffer_db_path=offline_buffer_db_path,
        offline_buffer_max_events=offline_buffer_max_events,
        edge_id=edge_id,
        hmac_signing_secret=hmac_signing_secret,
        pinned_server_cert_sha256=pinned_server_cert_sha256,
        core_tenant_id=core_tenant_id,
    )


@pytest.fixture
def transport_config() -> TransportConfig:
    return _edge_cfg()


def test_send_batch_uses_cert_and_verify(transport_config: TransportConfig) -> None:
    with patch("edge.transport.client.requests.Session") as mock_session_cls:
        mock_post = mock_session_cls.return_value.post
        mock_resp = mock_post.return_value
        mock_resp.status_code = 200
        mock_resp.raise_for_status = lambda: None

        mock_session = mock_session_cls.return_value
        client = MtlsTransportClient(transport_config)
        assert mock_session.cert == ("/tmp/client.crt", "/tmp/client.key")
        assert mock_session.verify == "/tmp/ca.crt"
        client.send_batch({"events": [], "count": 0})

        mock_post.assert_called_once()
        call_kw = mock_post.call_args[1]
        assert "cert" not in call_kw
        assert "verify" not in call_kw
        assert call_kw["json"] == {"events": [], "count": 0}
        assert call_kw["url"] == "https://backend.test/ingest"
        assert call_kw["headers"]["X-Tenant-ID"] == "tenant-demo"


def test_send_batch_raises_on_4xx(transport_config: TransportConfig) -> None:
    with patch("edge.transport.client.requests.Session") as mock_session_cls:
        mock_post = mock_session_cls.return_value.post
        mock_resp = mock_post.return_value
        mock_resp.status_code = 401

        client = MtlsTransportClient(transport_config)
        with pytest.raises(TransportError, match="Client error 401"):
            client.send_batch({"events": []})


def test_send_batch_retries_on_5xx(transport_config: TransportConfig) -> None:
    with patch("edge.transport.client.requests.Session") as mock_session_cls:
        mock_post = mock_session_cls.return_value.post
        mock_post.side_effect = [
            requests.RequestException("503"),
            requests.RequestException("503"),
            requests.RequestException("503"),
        ]

        client = MtlsTransportClient(transport_config)
        with pytest.raises(TransportError, match="Send failed after"):
            client.send_batch({"events": []})
        assert mock_post.call_count == 3


def test_send_batch_hmac_uses_raw_body_and_legacy_headers(transport_config: TransportConfig) -> None:
    secret = "unit-test-hmac-secret"
    cfg = _edge_cfg(hmac_signing_secret=secret)
    fixed_ts = 1_700_000_000
    payload = {"batch_sent_at": "2026-01-01T00:00:00+00:00", "count": 1, "events": [{"protocol": "MODBUS"}]}
    body_bytes = canonical_batch_body_bytes(payload)
    expected_hex = compute_hmac_sha256_hex(secret.encode("utf-8"), fixed_ts, body_bytes)

    with patch("edge.transport.client.requests.Session") as mock_session_cls, patch(
        "edge.transport.client.time.time", return_value=fixed_ts
    ):
        mock_post = mock_session_cls.return_value.post
        mock_resp = mock_post.return_value
        mock_resp.status_code = 200
        mock_resp.raise_for_status = lambda: None

        client = MtlsTransportClient(cfg)
        client.send_batch(payload)

        mock_post.assert_called_once()
        call_kw = mock_post.call_args[1]
        assert call_kw["data"] == body_bytes
        assert "json" not in call_kw
        assert call_kw["headers"]["Content-Type"] == "application/json"
        assert call_kw["headers"]["X-Edge-Timestamp"] == str(fixed_ts)
        parsed = parse_signature_header(call_kw["headers"]["X-Edge-Signature"])
        assert parsed == expected_hex
        assert call_kw["headers"]["X-Edge-Signature"] == format_signature_header(expected_hex)


def test_send_batch_hmac_phase3_inner_signing_and_headers(transport_config: TransportConfig) -> None:
    secret = "unit-test-hmac-secret"
    cfg = _edge_cfg(hmac_signing_secret=secret, core_tenant_id="tenant-edge-sim")
    fixed_ts = 1_700_000_000
    inner = {
        "tenant_id": "tenant-edge-sim",
        "events": [
            {
                "event_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "timestamp": "2026-01-01T00:00:00+00:00",
                "protocol": "modbus",
                "source_ip": "10.0.0.1",
                "dest_ip": "10.0.0.2",
            }
        ],
        "edge_id": cfg.edge_id,
        "batch_seq": 0,
    }
    sign_bytes = canonical_batch_body_bytes(inner)
    expected_hex = compute_hmac_sha256_hex(secret.encode("utf-8"), fixed_ts, sign_bytes)
    full = {**inner, "hmac": expected_hex}
    wire_bytes = canonical_batch_body_bytes(full)

    with patch("edge.transport.client.requests.Session") as mock_session_cls, patch(
        "edge.transport.client.time.time", return_value=fixed_ts
    ):
        mock_post = mock_session_cls.return_value.post
        mock_resp = mock_post.return_value
        mock_resp.status_code = 200
        mock_resp.raise_for_status = lambda: None

        client = MtlsTransportClient(cfg)
        client.send_batch(inner)

        mock_post.assert_called_once()
        call_kw = mock_post.call_args[1]
        assert call_kw["data"] == wire_bytes
        assert call_kw["headers"]["X-Timestamp"] == str(fixed_ts)
        assert call_kw["headers"]["X-HMAC-SHA256"] == expected_hex.lower()
        assert call_kw["headers"]["X-Tenant-ID"] == "tenant-edge-sim"


def test_send_batch_hmac_includes_x_tenant_id_when_configured(transport_config: TransportConfig) -> None:
    secret = "unit-test-hmac-secret"
    cfg = _edge_cfg(hmac_signing_secret=secret, core_tenant_id="tenant-edge-sim")
    fixed_ts = 1_700_000_000
    payload = {"events": [], "count": 0}
    with patch("edge.transport.client.requests.Session") as mock_session_cls, patch(
        "edge.transport.client.time.time", return_value=fixed_ts
    ):
        mock_post = mock_session_cls.return_value.post
        mock_resp = mock_post.return_value
        mock_resp.status_code = 200
        mock_resp.raise_for_status = lambda: None

        client = MtlsTransportClient(cfg)
        client.send_batch(payload)

        call_kw = mock_post.call_args[1]
        assert call_kw["headers"]["X-Tenant-ID"] == "tenant-edge-sim"


def test_send_batch_tls_pinning_accepts_matching_fingerprint(transport_config: TransportConfig) -> None:
    fingerprint = "a" * 64
    cfg = _edge_cfg(
        hmac_signing_secret=None,
        pinned_server_cert_sha256=(fingerprint,),
    )
    with patch("edge.transport.client.requests.Session") as mock_session_cls, patch.object(
        MtlsTransportClient, "_peer_cert_sha256", return_value=fingerprint
    ):
        mock_post = mock_session_cls.return_value.post
        mock_resp = mock_post.return_value
        mock_resp.status_code = 200
        mock_resp.raise_for_status = lambda: None

        client = MtlsTransportClient(cfg)
        client.send_batch({"events": []})
        mock_post.assert_called_once()


def test_send_batch_tls_pinning_rejects_mismatch(transport_config: TransportConfig) -> None:
    cfg = _edge_cfg(
        hmac_signing_secret=None,
        pinned_server_cert_sha256=("b" * 64,),
    )
    with patch("edge.transport.client.requests.Session") as mock_session_cls, patch.object(
        MtlsTransportClient, "_peer_cert_sha256", return_value="c" * 64
    ):
        mock_post = mock_session_cls.return_value.post
        mock_resp = mock_post.return_value
        mock_resp.status_code = 200
        mock_resp.raise_for_status = lambda: None

        client = MtlsTransportClient(cfg)
        with pytest.raises(TransportError, match="TLS certificate pin mismatch"):
            client.send_batch({"events": []})


def test_send_batch_http_skips_client_cert() -> None:
    cfg = _edge_cfg(
        url="http://localhost:18088/edge/ingest",
        client_cert_path=None,
        client_key_path=None,
        ca_path=None,
    )
    with patch("edge.transport.client.requests.Session") as mock_session_cls:
        mock_post = mock_session_cls.return_value.post
        mock_resp = mock_post.return_value
        mock_resp.status_code = 200
        mock_resp.raise_for_status = lambda: None

        client = MtlsTransportClient(cfg)
        client.send_batch({"events": [], "count": 0})
        call_kw = mock_post.call_args[1]
        assert "cert" not in call_kw
