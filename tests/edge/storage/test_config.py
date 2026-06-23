from __future__ import annotations

import os

import pytest

from edge.storage.config import PostgresConfig


def test_from_env_raises_when_missing() -> None:
    env_backup = {k: os.environ.pop(k, None) for k in (
        "EDGE_DATABASE_URL", "EDGE_PG_HOST", "EDGE_PG_DBNAME",
        "EDGE_PG_USER", "EDGE_PG_PASSWORD", "EDGE_PG_PORT",
    )}
    try:
        with pytest.raises(ValueError, match="Missing PostgreSQL config"):
            PostgresConfig.from_env()
    finally:
        for k, v in env_backup.items():
            if v is not None:
                os.environ[k] = v


def test_from_env_accepts_url() -> None:
    url = "postgresql://u:p@localhost:5432/mydb"
    env_backup = os.environ.get("EDGE_DATABASE_URL")
    try:
        os.environ["EDGE_DATABASE_URL"] = url
        cfg = PostgresConfig.from_env()
        assert cfg.host == "localhost"
        assert cfg.port == 5432
        assert cfg.dbname == "mydb"
        assert cfg.user == "u"
        assert cfg.password == "p"
    finally:
        if env_backup is not None:
            os.environ["EDGE_DATABASE_URL"] = env_backup
        else:
            os.environ.pop("EDGE_DATABASE_URL", None)


def test_from_env_accepts_pg_vars() -> None:
    env_backup = {k: os.environ.get(k) for k in (
        "EDGE_DATABASE_URL", "EDGE_PG_HOST", "EDGE_PG_PORT",
        "EDGE_PG_DBNAME", "EDGE_PG_USER", "EDGE_PG_PASSWORD",
    )}
    try:
        os.environ.pop("EDGE_DATABASE_URL", None)
        os.environ["EDGE_PG_HOST"] = "pg.example.com"
        os.environ["EDGE_PG_PORT"] = "5433"
        os.environ["EDGE_PG_DBNAME"] = "edge"
        os.environ["EDGE_PG_USER"] = "edge_user"
        os.environ["EDGE_PG_PASSWORD"] = "secret"
        cfg = PostgresConfig.from_env()
        assert cfg.host == "pg.example.com"
        assert cfg.port == 5433
        assert cfg.dbname == "edge"
        assert cfg.user == "edge_user"
        assert cfg.password == "secret"
    finally:
        for k, v in env_backup.items():
            if v is not None:
                os.environ[k] = v
            else:
                os.environ.pop(k, None)


def test_connection_string_format() -> None:
    cfg = PostgresConfig(
        host="h", port=5432, dbname="d", user="u", password="p"
    )
    s = cfg.connection_string()
    assert "postgresql://" in s
    assert "u:p@" in s
    assert "h:5432/d" in s
