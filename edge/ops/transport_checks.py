from __future__ import annotations

import hashlib
import os
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from edge.transport.config import TransportConfig


@dataclass(slots=True, frozen=True)
class CheckIssue:
    code: str
    message: str


def _load_pem_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def cert_not_after(path: Path) -> datetime:
    cert = ssl._ssl._test_decode_cert(str(path))
    not_after = cert.get("notAfter")
    if not not_after:
        raise ValueError(f"Unable to read cert notAfter: {path}")
    # Example: "May  3 23:59:59 2027 GMT"
    dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
    return dt.replace(tzinfo=timezone.utc)


def cert_fingerprint_sha256(path: Path) -> str:
    pem_text = _load_pem_text(path)
    der = ssl.PEM_cert_to_DER_cert(pem_text)
    return hashlib.sha256(der).hexdigest().lower()


def days_until_expiry(path: Path, now: datetime | None = None) -> int:
    current = now or datetime.now(timezone.utc)
    exp = cert_not_after(path)
    delta = exp - current
    return int(delta.total_seconds() // 86400)


def check_cert_expiry(cert_paths: list[Path], warn_days: int, now: datetime | None = None) -> list[CheckIssue]:
    issues: list[CheckIssue] = []
    for p in cert_paths:
        if not p.exists():
            issues.append(CheckIssue("missing_cert", f"Certificate file missing: {p}"))
            continue
        try:
            left = days_until_expiry(p, now=now)
        except Exception as e:
            issues.append(CheckIssue("invalid_cert", f"Failed to parse certificate {p}: {e}"))
            continue
        if left < 0:
            issues.append(CheckIssue("expired_cert", f"Certificate expired: {p} ({left} days)"))
        elif left <= warn_days:
            issues.append(CheckIssue("expiring_soon", f"Certificate expiring soon: {p} ({left} days)"))
    return issues


def check_tls_pin_overlap(
    pinned_fingerprints: tuple[str, ...],
    current_server_cert: Path | None,
    next_server_cert: Path | None,
) -> list[CheckIssue]:
    issues: list[CheckIssue] = []
    if not pinned_fingerprints:
        issues.append(CheckIssue("pinning_disabled", "No pinned fingerprints configured"))
        return issues
    pins = set(x.lower() for x in pinned_fingerprints)
    if current_server_cert is not None:
        if not current_server_cert.exists():
            issues.append(CheckIssue("missing_current_cert", f"Current server cert not found: {current_server_cert}"))
        else:
            current_fp = cert_fingerprint_sha256(current_server_cert)
            if current_fp not in pins:
                issues.append(CheckIssue("current_cert_not_pinned", "Current server cert fingerprint not pinned"))
    if next_server_cert is not None:
        if not next_server_cert.exists():
            issues.append(CheckIssue("missing_next_cert", f"Next server cert not found: {next_server_cert}"))
        else:
            next_fp = cert_fingerprint_sha256(next_server_cert)
            if next_fp not in pins:
                issues.append(CheckIssue("next_cert_not_pinned", "Next server cert fingerprint not pinned"))
    return issues


def load_transport_config_from_env() -> TransportConfig | None:
    return TransportConfig.from_env()


def check_transport_runtime_env() -> tuple[TransportConfig | None, list[CheckIssue]]:
    issues: list[CheckIssue] = []
    cfg = load_transport_config_from_env()
    if cfg is None:
        issues.append(CheckIssue("transport_disabled", "Transport is disabled (EDGE_TRANSPORT_URL not set)"))
        return None, issues

    if cfg.client_cert_path is not None:
        if not cfg.client_cert_path.exists():
            issues.append(CheckIssue("missing_client_cert", f"Missing client cert: {cfg.client_cert_path}"))
    if cfg.client_key_path is not None:
        if not cfg.client_key_path.exists():
            issues.append(CheckIssue("missing_client_key", f"Missing client key: {cfg.client_key_path}"))
    if cfg.ca_path is not None and not cfg.ca_path.exists():
        issues.append(CheckIssue("missing_ca_cert", f"Missing CA cert: {cfg.ca_path}"))
    if cfg.batch_interval_sec < 5:
        issues.append(CheckIssue("aggressive_batch_interval", f"Batch interval very low: {cfg.batch_interval_sec}s"))
    if cfg.batch_max_size < 10:
        issues.append(CheckIssue("small_batch_size", f"Batch max size very low: {cfg.batch_max_size}"))
    if cfg.offline_buffer_max_events < 100:
        issues.append(CheckIssue("small_offline_buffer", f"Offline buffer max events low: {cfg.offline_buffer_max_events}"))
    return cfg, issues


def env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, str(default))
    try:
        return int(raw)
    except ValueError:
        return default
