from __future__ import annotations

import hashlib
import time
from typing import Any

import requests

from .config import TransportConfig
from .models import is_phase3_batch_envelope
from .signing import (
    canonical_batch_body_bytes,
    compute_hmac_sha256_hex,
    format_signature_header,
)

_HEADER_TIMESTAMP_LEGACY = "X-Edge-Timestamp"
_HEADER_SIGNATURE_LEGACY = "X-Edge-Signature"
_HEADER_TIMESTAMP = "X-Timestamp"
_HEADER_SIGNATURE = "X-HMAC-SHA256"
_HEADER_TENANT = "X-Tenant-ID"


class TransportError(Exception):
    """Raised when send fails after all retries (fail closed)."""


class MtlsTransportClient:
    """
    Outbound HTTPS client with optional mTLS (client certificate).

    No socket.send or packet injection; uses requests only.
    """

    def __init__(self, config: TransportConfig) -> None:
        self._config = config
        self._session = requests.Session()
        if config.client_cert_path and config.client_key_path:
            cert_path = str(config.client_cert_path)
            key_path = str(config.client_key_path)
            self._session.cert = (cert_path, key_path)
            self._cert: tuple[str, str] | None = (cert_path, key_path)
        else:
            self._cert = None
        if config.ca_path:
            self._session.verify = str(config.ca_path)
            self._verify: bool | str = str(config.ca_path)
        else:
            self._session.verify = True
            self._verify = True

    def _peer_cert_sha256(self, resp: requests.Response) -> str | None:
        try:
            sock = resp.raw.connection.sock
            cert_der = sock.getpeercert(binary_form=True)
        except Exception:
            return None
        if not cert_der:
            return None
        return hashlib.sha256(cert_der).hexdigest().lower()

    def send_batch(self, payload: dict[str, Any]) -> None:
        """
        POST JSON payload to the configured URL.

        Retries with exponential backoff on 5xx or connection errors.
        Raises TransportError after max_retries (fail closed).
        """
        url = self._config.url
        headers: dict[str, str] = {"Content-Type": "application/json"}
        tenant = self._config.core_tenant_id or "tenant-demo"
        headers[_HEADER_TENANT] = tenant

        body_bytes: bytes | None = None
        wire_bytes: bytes | None = None
        if self._config.hmac_signing_secret:
            ts = int(time.time())
            secret = self._config.hmac_signing_secret.encode("utf-8")
            if is_phase3_batch_envelope(payload):
                inner = {k: v for k, v in payload.items() if k != "hmac"}
                sign_bytes = canonical_batch_body_bytes(inner)
                sig_hex = compute_hmac_sha256_hex(secret, ts, sign_bytes)
                full = {**inner, "hmac": sig_hex}
                wire_bytes = canonical_batch_body_bytes(full)
                headers[_HEADER_TIMESTAMP] = str(ts)
                headers[_HEADER_SIGNATURE] = sig_hex.lower()
            else:
                body_bytes = canonical_batch_body_bytes(payload)
                sig_hex = compute_hmac_sha256_hex(secret, ts, body_bytes)
                wire_bytes = body_bytes
                headers[_HEADER_TIMESTAMP_LEGACY] = str(ts)
                headers[_HEADER_SIGNATURE_LEGACY] = format_signature_header(sig_hex)
        last_exc: Exception | None = None
        for attempt in range(self._config.max_retries + 1):
            try:
                post_kw: dict[str, Any] = {
                    "url": url,
                    "headers": headers,
                    "timeout": 90,
                }
                if wire_bytes is not None:
                    post_kw["data"] = wire_bytes
                elif body_bytes is not None:
                    post_kw["data"] = body_bytes
                else:
                    post_kw["json"] = payload
                resp = self._session.post(**post_kw)
                if self._config.pinned_server_cert_sha256:
                    observed = self._peer_cert_sha256(resp)
                    if observed is None:
                        raise TransportError("TLS pinning enabled but peer certificate fingerprint unavailable")
                    if observed not in self._config.pinned_server_cert_sha256:
                        raise TransportError("TLS certificate pin mismatch")
                if 400 <= resp.status_code < 500:
                    raise TransportError(
                        f"Client error {resp.status_code}, no retry"
                    )
                resp.raise_for_status()
                return
            except requests.RequestException as e:
                last_exc = e
                if attempt < self._config.max_retries:
                    time.sleep(2**attempt)
        raise TransportError(
            f"Send failed after {self._config.max_retries + 1} attempts"
        ) from last_exc
