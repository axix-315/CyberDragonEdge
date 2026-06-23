"""
HMAC-SHA256 signing for outbound ingest batches (Edge → Core).

Phase 3 batches (``tenant_id``, ``edge_id``, ``batch_seq``, ``events``) are
signed over canonical JSON of the envelope **excluding** the ``hmac`` field.
``MtlsTransportClient`` adds ``X-Timestamp`` and ``X-HMAC-SHA256`` (64-char hex).

Legacy batches (``batch_sent_at``, ``count``, ``events``) use:

- ``X-Edge-Timestamp`` + ``X-Edge-Signature: sha256=<hex>`` over the **full**
  canonical body bytes (same as the HTTP POST body).

Message bytes for HMAC::

    UTF-8(timestamp) + b"\\n" + signing_body_bytes
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

_SIGNATURE_PREFIX = "sha256="


def canonical_batch_body_bytes(payload: dict[str, Any]) -> bytes:
    """Deterministic JSON encoding for signing and HTTP body."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def signing_message(timestamp: int, body_bytes: bytes) -> bytes:
    return str(timestamp).encode("utf-8") + b"\n" + body_bytes


def compute_hmac_sha256_hex(secret: bytes, timestamp: int, body_bytes: bytes) -> str:
    msg = signing_message(timestamp, body_bytes)
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def format_signature_header(hex_digest: str) -> str:
    return f"{_SIGNATURE_PREFIX}{hex_digest}"


def parse_signature_header(value: str) -> str:
    v = value.strip()
    if not v.startswith(_SIGNATURE_PREFIX):
        raise ValueError("Signature header must start with sha256=")
    return v[len(_SIGNATURE_PREFIX) :]


def verify_hmac_sha256_hex(
    secret: bytes,
    timestamp: int,
    body_bytes: bytes,
    signature_hex: str,
) -> bool:
    expected = compute_hmac_sha256_hex(secret, timestamp, body_bytes)
    return hmac.compare_digest(expected, signature_hex.lower())
