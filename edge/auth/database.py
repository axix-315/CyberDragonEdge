"""
SQLAlchemy engine and session for auth (users, login_logs).
Uses same PostgreSQL as Edge Collector. Tables created if not exist.
"""
from __future__ import annotations

from typing import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from edge.auth.base import Base
from edge.auth.models import LoginLog, User  # noqa: F401 - for create_all
from edge.storage.config import PostgresConfig
_engine = None
_SessionLocal = None


def init_engine(pg_config: PostgresConfig) -> None:
    """Create engine and tables. Call once at app startup."""
    global _engine, _SessionLocal
    # Use psycopg (v3) to match rest of Edge; SQLAlchemy default is psycopg2
    url = pg_config.connection_string().replace("postgresql://", "postgresql+psycopg://", 1)
    _engine = create_engine(
        url,
        pool_pre_ping=True,
        pool_size=2,
        max_overflow=0,
    )
    Base.metadata.create_all(bind=_engine)
    _SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=_engine)


def get_db() -> Generator[Session, None, None]:
    """Dependency: yield DB session for request scope."""
    if _SessionLocal is None:
        raise RuntimeError("Auth not initialized: call init_engine(pg_config) first")
    db = _SessionLocal()
    try:
        yield db
    finally:
        db.close()
