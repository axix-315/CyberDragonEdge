from __future__ import annotations

from edge.transport.signing import (
    canonical_batch_body_bytes,
    compute_hmac_sha256_hex,
    format_signature_header,
    parse_signature_header,
    verify_hmac_sha256_hex,
)


def test_hmac_round_trip() -> None:
    secret = b"test-secret-key"
    ts = 1_700_000_000
    payload = {"count": 1, "events": [{"a": 1}], "batch_sent_at": "2026-01-01T00:00:00+00:00"}
    body = canonical_batch_body_bytes(payload)
    hex_sig = compute_hmac_sha256_hex(secret, ts, body)
    header = format_signature_header(hex_sig)
    assert parse_signature_header(header) == hex_sig
    assert verify_hmac_sha256_hex(secret, ts, body, hex_sig) is True
    assert verify_hmac_sha256_hex(secret, ts, body, "deadbeef") is False
