from __future__ import annotations

import os
from pathlib import Path

import pytest

from edge.transport.config import TransportConfig


def test_from_env_returns_none_when_url_unset() -> None:
    env_backup = {k: os.environ.pop(k, None) for k in (
        "EDGE_TRANSPORT_URL", "EDGE_CLIENT_CERT_PATH", "EDGE_CLIENT_KEY_PATH",
        "EDGE_CA_PATH", "EDGE_BATCH_INTERVAL_SEC", "EDGE_BATCH_MAX_SIZE",
        "EDGE_TRANSPORT_MAX_RETRIES", "EDGE_TENANT_ID", "EDGE_TRANSPORT_EDGE_ID",
    )}
    try:
        assert TransportConfig.from_env() is None
    finally:
        for k, v in env_backup.items():
            if v is not None:
                os.environ[k] = v


def test_from_env_raises_when_https_url_set_but_cert_missing() -> None:
    env_backup = {}
    for key in (
        "EDGE_TRANSPORT_URL", "EDGE_CLIENT_CERT_PATH", "EDGE_CLIENT_KEY_PATH",
        "EDGE_TRANSPORT_EDGE_ID",
    ):
        env_backup[key] = os.environ.get(key)
    try:
        os.environ["EDGE_TRANSPORT_URL"] = "https://api.example.com"
        os.environ.pop("EDGE_CLIENT_CERT_PATH", None)
        os.environ.pop("EDGE_CLIENT_KEY_PATH", None)
        os.environ.pop("EDGE_TRANSPORT_EDGE_ID", None)
        with pytest.raises(ValueError, match="EDGE_CLIENT_CERT_PATH"):
            TransportConfig.from_env()
    finally:
        for k, v in env_backup.items():
            if v is not None:
                os.environ[k] = v
            else:
                os.environ.pop(k, None)


def test_from_env_http_url_allows_missing_mtls_material() -> None:
    env_backup = {}
    for key in (
        "EDGE_TRANSPORT_URL", "EDGE_CLIENT_CERT_PATH", "EDGE_CLIENT_KEY_PATH",
        "EDGE_CA_PATH", "EDGE_BATCH_INTERVAL_SEC", "EDGE_BATCH_MAX_SIZE",
        "EDGE_TRANSPORT_MAX_RETRIES", "EDGE_TENANT_ID", "EDGE_TRANSPORT_EDGE_ID",
    ):
        env_backup[key] = os.environ.get(key)
    try:
        os.environ["EDGE_TRANSPORT_URL"] = "http://localhost:18088/edge/ingest"
        os.environ.pop("EDGE_CLIENT_CERT_PATH", None)
        os.environ.pop("EDGE_CLIENT_KEY_PATH", None)
        os.environ.pop("EDGE_CA_PATH", None)
        os.environ.pop("EDGE_BATCH_INTERVAL_SEC", None)
        os.environ.pop("EDGE_BATCH_MAX_SIZE", None)
        os.environ.pop("EDGE_TRANSPORT_MAX_RETRIES", None)
        os.environ.pop("EDGE_TENANT_ID", None)
        os.environ["EDGE_TRANSPORT_EDGE_ID"] = "00000000-0000-4000-8000-000000000099"
        cfg = TransportConfig.from_env()
        assert cfg is not None
        assert cfg.url == "http://localhost:18088/edge/ingest"
        assert cfg.client_cert_path is None
        assert cfg.client_key_path is None
        assert cfg.max_retries == 3
        assert cfg.core_tenant_id == "tenant-demo"
    finally:
        for k, v in env_backup.items():
            if v is not None:
                os.environ[k] = v
            else:
                os.environ.pop(k, None)


def test_from_env_returns_config_when_https_and_certs_set() -> None:
    env_backup = {}
    for key in (
        "EDGE_TRANSPORT_URL", "EDGE_CLIENT_CERT_PATH", "EDGE_CLIENT_KEY_PATH",
        "EDGE_CA_PATH", "EDGE_BATCH_INTERVAL_SEC", "EDGE_BATCH_MAX_SIZE",
        "EDGE_TRANSPORT_MAX_RETRIES", "EDGE_TENANT_ID", "EDGE_TRANSPORT_EDGE_ID",
    ):
        env_backup[key] = os.environ.get(key)
    try:
        os.environ["EDGE_TRANSPORT_URL"] = "https://api.example.com"
        os.environ["EDGE_CLIENT_CERT_PATH"] = "/tmp/client.crt"
        os.environ["EDGE_CLIENT_KEY_PATH"] = "/tmp/client.key"
        os.environ.pop("EDGE_CA_PATH", None)
        os.environ.pop("EDGE_BATCH_INTERVAL_SEC", None)
        os.environ.pop("EDGE_BATCH_MAX_SIZE", None)
        os.environ.pop("EDGE_TRANSPORT_MAX_RETRIES", None)
        os.environ.pop("EDGE_TRANSPORT_EDGE_ID", None)
        cfg = TransportConfig.from_env()
        assert cfg is not None
        assert cfg.url == "https://api.example.com"
        assert cfg.client_cert_path == Path("/tmp/client.crt")
        assert cfg.client_key_path == Path("/tmp/client.key")
        assert cfg.ca_path is None
        assert cfg.batch_interval_sec == 60
        assert cfg.batch_max_size == 100
        assert cfg.max_retries == 3
        assert cfg.edge_id  # generated UUID string
    finally:
        for k, v in env_backup.items():
            if v is not None:
                os.environ[k] = v
            else:
                os.environ.pop(k, None)
