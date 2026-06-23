from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path

from edge.transport.config import TransportConfig

logger = logging.getLogger(__name__)


def client_cert_days_remaining(cert_path: Path, *, now: datetime | None = None) -> int:
    """Return days until client certificate expiry (negative if expired)."""
    from cryptography import x509

    current = now or datetime.now(timezone.utc)
    pem = cert_path.read_bytes()
    cert = x509.load_pem_x509_certificate(pem)
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=timezone.utc)
    return int((not_after - current).total_seconds() // 86400)


def validate_transport_certificates(config: TransportConfig, *, warn_days: int = 30) -> int | None:
    """
    Validate client certificate on startup.

    Raises RuntimeError if expired. Logs warning if expiring within warn_days.
    Returns days_remaining when a client cert is configured, else None.
    """
    if config.client_cert_path is None:
        return None
    cert_path = config.client_cert_path
    if not cert_path.exists():
        raise RuntimeError(f"Edge client cert not found: {cert_path}")
    if config.client_key_path is not None and not config.client_key_path.exists():
        raise RuntimeError(f"Edge client key not found: {config.client_key_path}")
    if config.ca_path is not None and not config.ca_path.exists():
        raise RuntimeError(f"Edge CA cert not found: {config.ca_path}")

    days_remaining = client_cert_days_remaining(cert_path)
    if days_remaining < 0:
        raise RuntimeError("Edge client cert has expired — renew before restarting")
    if days_remaining < warn_days:
        logger.warning("Edge cert expires in %s days", days_remaining)
    return days_remaining
