from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(slots=True, frozen=True)
class BufferedEvent:
    row_id: int
    event_id: str
    payload: dict[str, Any]


class OfflineEventBuffer:
    """
    Durable SQLite-backed FIFO buffer for outbound transport events.

    Uses SQLite WAL mode for resilience and supports replay-on-reconnect.
    """

    def __init__(self, db_path: Path, max_events: int = 5000) -> None:
        self._db_path = db_path
        self._max_events = max_events
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS buffered_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.commit()

    def enqueue_many(self, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        with self._connect() as conn:
            for event in events:
                event_id = str(event.get("event_id") or self._stable_event_id(event))
                payload_json = json.dumps(event, default=str)
                conn.execute(
                    """
                    INSERT OR IGNORE INTO buffered_events (event_id, payload)
                    VALUES (?, ?)
                    """,
                    (event_id, payload_json),
                )
            conn.commit()
            self._trim_unsafe(conn)

    def dequeue_batch(self, limit: int) -> list[BufferedEvent]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, event_id, payload
                FROM buffered_events
                ORDER BY id ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            BufferedEvent(
                row_id=int(row["id"]),
                event_id=str(row["event_id"]),
                payload=json.loads(str(row["payload"])),
            )
            for row in rows
        ]

    def ack_many(self, row_ids: list[int]) -> None:
        if not row_ids:
            return
        placeholders = ",".join("?" for _ in row_ids)
        with self._connect() as conn:
            conn.execute(
                f"DELETE FROM buffered_events WHERE id IN ({placeholders})",
                row_ids,
            )
            conn.commit()

    def count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM buffered_events").fetchone()
            return int(row["c"]) if row else 0

    def status(self) -> dict[str, int | str]:
        return {
            "db_path": str(self._db_path),
            "buffered_event_count": self.count(),
            "max_events": self._max_events,
        }

    def _trim_unsafe(self, conn: sqlite3.Connection) -> None:
        row = conn.execute("SELECT COUNT(*) AS c FROM buffered_events").fetchone()
        count = int(row["c"]) if row else 0
        overflow = count - self._max_events
        if overflow <= 0:
            return
        conn.execute(
            """
            DELETE FROM buffered_events
            WHERE id IN (
                SELECT id FROM buffered_events ORDER BY id ASC LIMIT ?
            )
            """,
            (overflow,),
        )
        conn.commit()

    @staticmethod
    def _stable_event_id(event: dict[str, Any]) -> str:
        parts = [
            str(event.get("timestamp", "")),
            str(event.get("src_ip", "")),
            str(event.get("source_ip", "")),
            str(event.get("src_port", "")),
            str(event.get("dst_ip", "")),
            str(event.get("dest_ip", "")),
            str(event.get("dst_port", "")),
            str(event.get("protocol", "")),
            str(event.get("function_code", "")),
            str(event.get("message_type", "")),
        ]
        return "|".join(parts)
