from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from .hashchain import GENESIS_HASH, compute_entry_hash, discover_last_chain_hash


class AuditLogger:
    """
    Append-only, structured JSON audit logger.

    Writes to a file (append mode only) and optionally to the
    audit_log table via a callback. No log overwrites or deletes.
    """

    def __init__(self, log_path: Path, db_writer: _DbAuditWriter | None = None) -> None:
        self._log_path = log_path
        self._db_writer = db_writer
        self._last_hash = discover_last_chain_hash(log_path)
        logger_name = f"cyberdragon.audit.{log_path.resolve()}"
        self._file_logger = logging.getLogger(logger_name)
        self._file_logger.setLevel(logging.INFO)
        self._file_logger.propagate = False
        if not self._file_logger.handlers:
            handler = logging.FileHandler(str(log_path), mode="a", encoding="utf-8")
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._file_logger.addHandler(handler)

    def log(self, action: str, details: dict[str, Any] | None = None) -> None:
        """Append one audit entry (file + optional DB). Never overwrites."""
        entry = {
            "event_id": uuid4().hex,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "details": details or {},
            "prev_hash": self._last_hash or GENESIS_HASH,
        }
        entry["entry_hash"] = compute_entry_hash(entry)
        line = json.dumps(entry, default=str)
        self._file_logger.info(line)
        self._last_hash = str(entry["entry_hash"])
        if self._db_writer:
            self._db_writer.write(action, details)


class _DbAuditWriter:
    """Writes audit entries to the audit_log table."""

    def __init__(self, pg_config: Any) -> None:
        self._config = pg_config

    def write(self, action: str, details: dict[str, Any] | None) -> None:
        import psycopg
        try:
            conn_str = self._config.connection_string()
            details_json = json.dumps(details or {}, default=str)
            with psycopg.connect(conn_str) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO audit_log (action, details) VALUES (%s, %s::jsonb)",
                        (action, details_json),
                    )
                    conn.commit()
        except Exception as e:  # e.g. UndefinedTable if migrations not yet run
            if "audit_log" in str(e) or "relation" in str(e).lower():
                pass  # file log already wrote; skip DB to avoid startup crash
            else:
                raise


def create_audit_logger(
    log_path: Path,
    pg_config: Any | None = None,
) -> AuditLogger:
    """Factory: create AuditLogger with optional DB writer."""
    db_writer = _DbAuditWriter(pg_config) if pg_config else None
    return AuditLogger(log_path=log_path, db_writer=db_writer)
