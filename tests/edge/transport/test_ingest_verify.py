from __future__ import annotations

from edge.transport.ingest_verify import ReplayWindowGuard, verify_ingest_request
from edge.transport.signing import canonical_batch_body_bytes, compute_hmac_sha256_hex, format_signature_header


def _signed(secret: str, ts: int, payload: dict) -> tuple[bytes, str, str]:
    body = canonical_batch_body_bytes(payload)
    sig = compute_hmac_sha256_hex(secret.encode("utf-8"), ts, body)
    return body, str(ts), format_signature_header(sig)


def test_verify_ingest_request_ok() -> None:
    secret = "s3cret"
    ts = 1700000000
    body, ts_h, sig_h = _signed(secret, ts, {"count": 1, "events": []})
    ok, reason = verify_ingest_request(
        secret=secret,
        body_bytes=body,
        timestamp_header=ts_h,
        signature_header=sig_h,
        max_skew_seconds=60,
        now_epoch=ts + 5,
    )
    assert ok is True
    assert reason == "ok"


def test_verify_ingest_request_replay_detected() -> None:
    secret = "s3cret"
    ts = 1700000000
    body, ts_h, sig_h = _signed(secret, ts, {"count": 1, "events": []})
    guard = ReplayWindowGuard(ttl_seconds=300)
    ok1, _ = verify_ingest_request(
        secret=secret,
        body_bytes=body,
        timestamp_header=ts_h,
        signature_header=sig_h,
        replay_guard=guard,
        now_epoch=ts + 1,
    )
    ok2, reason2 = verify_ingest_request(
        secret=secret,
        body_bytes=body,
        timestamp_header=ts_h,
        signature_header=sig_h,
        replay_guard=guard,
        now_epoch=ts + 2,
    )
    assert ok1 is True
    assert ok2 is False
    assert reason2 == "replay_detected"


def test_verify_ingest_request_skew_exceeded() -> None:
    secret = "s3cret"
    ts = 1700000000
    body, ts_h, sig_h = _signed(secret, ts, {"count": 1, "events": []})
    ok, reason = verify_ingest_request(
        secret=secret,
        body_bytes=body,
        timestamp_header=ts_h,
        signature_header=sig_h,
        max_skew_seconds=10,
        now_epoch=ts + 100,
    )
    assert ok is False
    assert reason == "timestamp_skew_exceeded"


def test_verify_ingest_request_missing_headers() -> None:
    ok, reason = verify_ingest_request(
        secret="s3cret",
        body_bytes=b"{}",
        timestamp_header=None,
        signature_header=None,
    )
    assert ok is False
    assert reason == "missing_signature_headers"


def test_verify_ingest_request_invalid_signature_header() -> None:
    secret = "s3cret"
    ts = 1700000000
    body = b'{"count":1}'
    ok, reason = verify_ingest_request(
        secret=secret,
        body_bytes=body,
        timestamp_header=str(ts),
        signature_header="not-valid",
        max_skew_seconds=60,
        now_epoch=ts,
    )
    assert ok is False
    assert reason == "invalid_signature_header"


def test_verify_ingest_request_signature_mismatch() -> None:
    secret = "s3cret"
    ts = 1700000000
    body, ts_h, sig_h = _signed(secret, ts, {"count": 1, "events": []})
    tampered = body + b"!"
    ok, reason = verify_ingest_request(
        secret=secret,
        body_bytes=tampered,
        timestamp_header=ts_h,
        signature_header=sig_h,
        max_skew_seconds=60,
        now_epoch=ts + 1,
    )
    assert ok is False
    assert reason == "signature_mismatch"
