from __future__ import annotations

import time
from dataclasses import dataclass, field

from .signing import parse_signature_header, verify_hmac_sha256_hex


@dataclass(slots=True)
class ReplayWindowGuard:
    ttl_seconds: int = 300
    _seen: dict[str, int] = field(default_factory=dict)

    def check_and_mark(self, nonce: str, now_epoch: int | None = None) -> bool:
        now = int(now_epoch if now_epoch is not None else time.time())
        self._prune(now)
        if nonce in self._seen:
            return False
        self._seen[nonce] = now + self.ttl_seconds
        return True

    def _prune(self, now_epoch: int) -> None:
        expired = [k for k, exp in self._seen.items() if exp <= now_epoch]
        for k in expired:
            del self._seen[k]


def verify_ingest_request(
    *,
    secret: str,
    body_bytes: bytes,
    timestamp_header: str | None,
    signature_header: str | None,
    max_skew_seconds: int = 300,
    replay_guard: ReplayWindowGuard | None = None,
    now_epoch: int | None = None,
) -> tuple[bool, str]:
    if not timestamp_header or not signature_header:
        return False, "missing_signature_headers"
    try:
        ts = int(timestamp_header.strip())
    except ValueError:
        return False, "invalid_timestamp_header"
    now = int(now_epoch if now_epoch is not None else time.time())
    if abs(now - ts) > max_skew_seconds:
        return False, "timestamp_skew_exceeded"
    try:
        sig_hex = parse_signature_header(signature_header)
    except ValueError:
        return False, "invalid_signature_header"
    ok = verify_hmac_sha256_hex(secret.encode("utf-8"), ts, body_bytes, sig_hex)
    if not ok:
        return False, "signature_mismatch"
    if replay_guard is not None:
        nonce = f"{ts}:{sig_hex}"
        if not replay_guard.check_and_mark(nonce, now_epoch=now):
            return False, "replay_detected"
    return True, "ok"
