from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Final

_ENV_URL: Final[str] = "EDGE_DATABASE_URL"
_ENV_HOST: Final[str] = "EDGE_PG_HOST"
_ENV_PORT: Final[str] = "EDGE_PG_PORT"
_ENV_DB: Final[str] = "EDGE_PG_DBNAME"
_ENV_USER: Final[str] = "EDGE_PG_USER"
_ENV_PASSWORD: Final[str] = "EDGE_PG_PASSWORD"


@dataclass(slots=True, frozen=True)
class PostgresConfig:
    """
    PostgreSQL connection config from environment.

    Prefer EDGE_DATABASE_URL; otherwise use EDGE_PG_* vars.
    Fail closed: no defaults for credentials.
    """

    host: str
    port: int
    dbname: str
    user: str
    password: str

    def connection_string(self) -> str:
        return (
            f"postgresql://{self.user}:{self.password}"
            f"@{self.host}:{self.port}/{self.dbname}"
        )

    @classmethod
    def from_env(cls) -> PostgresConfig:
        """
        Load config from environment.

        Raises ValueError if required vars are missing.
        """
        url = os.environ.get(_ENV_URL)
        if url:
            return cls._from_url(url)
        host = os.environ.get(_ENV_HOST)
        port_s = os.environ.get(_ENV_PORT, "5432")
        dbname = os.environ.get(_ENV_DB)
        user = os.environ.get(_ENV_USER)
        password = os.environ.get(_ENV_PASSWORD)
        if not all([host, dbname, user, password]):
            raise ValueError(
                "Missing PostgreSQL config: set EDGE_DATABASE_URL or "
                "EDGE_PG_HOST, EDGE_PG_DBNAME, EDGE_PG_USER, EDGE_PG_PASSWORD"
            )
        try:
            port = int(port_s)
        except ValueError:
            raise ValueError(f"EDGE_PG_PORT must be integer, got {port_s!r}")
        return cls(host=host, port=port, dbname=dbname, user=user, password=password)

    @classmethod
    def _from_url(cls, url: str) -> PostgresConfig:
        """Parse a postgresql:// URL into config (minimal parser, no secrets in logs)."""
        if not url.startswith("postgresql://"):
            raise ValueError("EDGE_DATABASE_URL must start with postgresql://")
        rest = url.removeprefix("postgresql://")
        if "@" not in rest or "/" not in rest:
            raise ValueError("EDGE_DATABASE_URL must be postgresql://user:password@host:port/dbname")
        auth, host_part = rest.rsplit("@", 1)
        if ":" in auth:
            user, password = auth.split(":", 1)
        else:
            user = auth
            password = ""
        host_port, dbname = host_part.split("/", 1)
        if ":" in host_port:
            host, port_s = host_port.rsplit(":", 1)
            try:
                port = int(port_s)
            except ValueError:
                port = 5432
        else:
            host = host_port
            port = 5432
        return cls(host=host, port=port, dbname=dbname, user=user, password=password)
