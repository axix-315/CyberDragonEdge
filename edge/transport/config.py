from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import yaml

_ENV_URL: Final[str] = "EDGE_TRANSPORT_URL"
_ENV_CERT: Final[str] = "EDGE_CLIENT_CERT_PATH"
_ENV_KEY: Final[str] = "EDGE_CLIENT_KEY_PATH"
_ENV_CA: Final[str] = "EDGE_CA_PATH"
_ENV_BATCH_INTERVAL: Final[str] = "EDGE_BATCH_INTERVAL_SEC"
_ENV_BATCH_MAX: Final[str] = "EDGE_BATCH_MAX_SIZE"
_ENV_MAX_RETRIES: Final[str] = "EDGE_TRANSPORT_MAX_RETRIES"
_ENV_OFFLINE_DB: Final[str] = "EDGE_OFFLINE_BUFFER_DB"
_ENV_OFFLINE_MAX_EVENTS: Final[str] = "EDGE_OFFLINE_BUFFER_MAX_EVENTS"
_ENV_HMAC_SECRET: Final[str] = "EDGE_TRANSPORT_HMAC_SECRET"
_ENV_PINNED_SERVER_CERT_SHA256: Final[str] = "EDGE_PINNED_SERVER_CERT_SHA256"
_ENV_CORE_TENANT: Final[str] = "EDGE_TENANT_ID"
_ENV_EDGE_ID: Final[str] = "EDGE_TRANSPORT_EDGE_ID"


def _is_hex_sha256(value: str) -> bool:
    if len(value) != 64:
        return False
    allowed = set("0123456789abcdef")
    return all(ch in allowed for ch in value)


@dataclass(slots=True, frozen=True)
class TransportConfig:
    """
    Transport config from environment.

    For ``https://`` URLs, client certificate and key paths are required.
    For ``http://`` URLs (e.g. local Core), mTLS paths are optional.
    """

    url: str
    client_cert_path: Path | None
    client_key_path: Path | None
    ca_path: Path | None
    batch_interval_sec: int
    batch_max_size: int
    max_retries: int
    offline_buffer_db_path: Path
    offline_buffer_max_events: int
    edge_id: str
    hmac_signing_secret: str | None = None
    pinned_server_cert_sha256: tuple[str, ...] = ()
    core_tenant_id: str = "tenant-demo"

    @classmethod
    def from_yaml_section(cls, section: dict[str, Any]) -> TransportConfig | None:
        """Build transport config from a YAML ``transport:`` mapping (see config/config.yaml.example)."""
        url = str(section.get("url") or "").strip().rstrip("/")
        if not url:
            return None
        cert_raw = section.get("client_cert")
        key_raw = section.get("client_key")
        ca_raw = section.get("ca_cert") or section.get("ca_path")
        is_http = url.lower().startswith("http://")
        if is_http:
            cert_path = Path(cert_raw) if cert_raw else None
            key_path = Path(key_raw) if key_raw else None
        else:
            if not cert_raw or not key_raw:
                raise ValueError("transport.client_cert and transport.client_key are required for https:// URLs")
            cert_path = Path(str(cert_raw))
            key_path = Path(str(key_raw))
        interval = int(section.get("batch_interval_sec", 60))
        max_size = int(section.get("batch_max_size", 100))
        retries = int(section.get("max_retries", 3))
        offline_db = str(section.get("offline_buffer_db", "data/offline_buffer.db"))
        offline_max = int(section.get("offline_buffer_max_events", 5000))
        hmac_secret = section.get("hmac_secret")
        hmac_secret = str(hmac_secret).strip() if hmac_secret else None
        if not hmac_secret:
            hmac_raw = os.environ.get(_ENV_HMAC_SECRET, "")
            hmac_secret = hmac_raw.strip() if hmac_raw and hmac_raw.strip() else None
        pinned_raw = section.get("pinned_server_cert_sha256", "")
        pinned = tuple(
            item.strip().lower()
            for item in str(pinned_raw).split(",")
            if item.strip()
        )
        tenant = str(section.get("tenant_id") or section.get("core_tenant_id") or "tenant-demo").strip()
        edge_id = str(section.get("edge_id") or uuid.uuid4()).strip()
        return cls(
            url=url,
            client_cert_path=cert_path,
            client_key_path=key_path,
            ca_path=Path(str(ca_raw)) if ca_raw else None,
            batch_interval_sec=interval,
            batch_max_size=max_size,
            max_retries=retries,
            offline_buffer_db_path=Path(offline_db),
            offline_buffer_max_events=offline_max,
            edge_id=edge_id or str(uuid.uuid4()),
            hmac_signing_secret=hmac_secret,
            pinned_server_cert_sha256=pinned,
            core_tenant_id=tenant or "tenant-demo",
        )

    @classmethod
    def load(cls) -> TransportConfig | None:
        """Load from EDGE_CONFIG_YAML transport section, else environment variables."""
        yaml_path = os.environ.get("EDGE_CONFIG_YAML", "").strip()
        if yaml_path and yaml is not None:
            path = Path(yaml_path)
            if path.exists():
                raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
                if isinstance(raw, dict):
                    section = raw.get("transport")
                    if isinstance(section, dict):
                        return cls.from_yaml_section(section)
        return cls.from_env()

    @classmethod
    def from_env(cls) -> TransportConfig | None:
        """
        Load config from environment.

        Returns None if EDGE_TRANSPORT_URL is not set (transport disabled).
        Raises ValueError if URL is set but required TLS material is missing.
        """
        url = os.environ.get(_ENV_URL)
        if not url or not url.strip():
            return None
        url = url.strip().rstrip("/")
        is_http = url.lower().startswith("http://")
        cert = os.environ.get(_ENV_CERT)
        key = os.environ.get(_ENV_KEY)
        if is_http:
            if (cert or key) and not (cert and key):
                raise ValueError(
                    "When EDGE_TRANSPORT_URL is http://, set both EDGE_CLIENT_CERT_PATH "
                    "and EDGE_CLIENT_KEY_PATH, or omit both for mTLS-free local transport"
                )
            cert_path = Path(cert) if cert else None
            key_path = Path(key) if key else None
        else:
            if not cert or not key:
                raise ValueError(
                    "When EDGE_TRANSPORT_URL is https://, EDGE_CLIENT_CERT_PATH and "
                    "EDGE_CLIENT_KEY_PATH are required"
                )
            cert_path = Path(cert)
            key_path = Path(key)
        ca = os.environ.get(_ENV_CA)
        interval_s = os.environ.get(_ENV_BATCH_INTERVAL, "60")
        max_size_s = os.environ.get(_ENV_BATCH_MAX, "100")
        retries_s = os.environ.get(_ENV_MAX_RETRIES, "3")
        offline_db = os.environ.get(_ENV_OFFLINE_DB, "data/offline_buffer.db")
        offline_max_events_s = os.environ.get(_ENV_OFFLINE_MAX_EVENTS, "5000")
        hmac_raw = os.environ.get(_ENV_HMAC_SECRET, "")
        hmac_secret = hmac_raw.strip() if hmac_raw and hmac_raw.strip() else None
        pinned_raw = os.environ.get(_ENV_PINNED_SERVER_CERT_SHA256, "")
        pinned = tuple(
            item.strip().lower()
            for item in pinned_raw.split(",")
            if item.strip()
        )
        tenant_raw = (os.environ.get(_ENV_CORE_TENANT) or "").strip()
        core_tenant_id = tenant_raw or "tenant-demo"
        edge_id_raw = (os.environ.get(_ENV_EDGE_ID) or "").strip()
        edge_id = edge_id_raw or str(uuid.uuid4())
        if pinned and not all(_is_hex_sha256(item) for item in pinned):
            raise ValueError(
                "EDGE_PINNED_SERVER_CERT_SHA256 must be a comma-separated list "
                "of 64-char lowercase hex SHA256 fingerprints"
            )
        try:
            interval = int(interval_s)
            max_size = int(max_size_s)
            retries = int(retries_s)
            offline_max_events = int(offline_max_events_s)
        except ValueError:
            raise ValueError(
                "EDGE_BATCH_INTERVAL_SEC, EDGE_BATCH_MAX_SIZE, "
                "EDGE_TRANSPORT_MAX_RETRIES, EDGE_OFFLINE_BUFFER_MAX_EVENTS must be integers"
            )
        if interval < 1 or max_size < 1 or retries < 0 or offline_max_events < 1:
            raise ValueError("Batch interval/max size/offline max events must be >= 1; max retries >= 0")
        return cls(
            url=url,
            client_cert_path=cert_path,
            client_key_path=key_path,
            ca_path=Path(ca) if ca else None,
            batch_interval_sec=interval,
            batch_max_size=max_size,
            max_retries=retries,
            offline_buffer_db_path=Path(offline_db),
            offline_buffer_max_events=offline_max_events,
            edge_id=edge_id,
            hmac_signing_secret=hmac_secret,
            pinned_server_cert_sha256=pinned,
            core_tenant_id=core_tenant_id,
        )
