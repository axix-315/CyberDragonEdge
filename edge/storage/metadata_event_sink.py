"""
PostgreSQL sink for IT/IIoT metadata events.

Writes MetadataEvent to the same events table so the dashboard Events tab
shows RDP, SSH, SMB, DNS, MQTT, etc. with action, user_hint, external_exposure.
"""
from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Iterator

import psycopg

from edge.storage.config import PostgresConfig


class PostgresMetadataEventSink:
    """
    Writes metadata events (IT/IIoT) to the events table.
    Safe to use from the capture thread.
    """

    def __init__(self, config: PostgresConfig) -> None:
        self._config = config

    @contextmanager
    def _connect(self) -> Iterator[psycopg.Connection]:
        with psycopg.connect(self._config.connection_string()) as conn:
            yield conn

    def handle_metadata_event(self, event: object, created_at: datetime | None = None) -> None:
        """Insert one metadata event. event has protocol, src_ip, dst_ip, action, user_hint, external_exposure."""
        ts = created_at
        if ts is None:
            ts = datetime.now(timezone.utc)
        elif ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        payload = {
            "action": getattr(event, "action", None),
            "user_hint": getattr(event, "user_hint", None),
            "external_exposure": getattr(event, "external_exposure", False),
        }
        payload_json = json.dumps(payload)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO events (created_at, src_ip, dst_ip, protocol, payload)
                    VALUES (%s, %s, %s, %s, %s::jsonb)
                    """,
                    (
                        ts,
                        getattr(event, "src_ip", ""),
                        getattr(event, "dst_ip", ""),
                        getattr(event, "protocol", ""),
                        payload_json,
                    ),
                )
                conn.commit()
