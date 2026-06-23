"""
PostgreSQL sink for normalized security events.
"""
from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import timezone
from typing import Iterator

import psycopg

from edge.eventing.models import SecurityEvent

from .config import PostgresConfig


class PostgresSecurityEventSink:
    """Writes normalized security events into the security_events table."""

    def __init__(self, config: PostgresConfig) -> None:
        self._config = config

    @contextmanager
    def _connect(self) -> Iterator[psycopg.Connection]:
        with psycopg.connect(self._config.connection_string()) as conn:
            yield conn

    def handle_security_event(self, event: SecurityEvent) -> None:
        created_at = event.timestamp
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)

        payload = {
            "function_code": event.function_code,
            "source_zone": event.source_zone,
            "destination_zone": event.destination_zone,
            "zone_violation": event.zone_violation,
            "tags": list(event.tags),
            "raw_evidence": event.raw_evidence,
            "edge_id": event.edge_id,
            "site_id": event.site_id,
        }
        payload_json = json.dumps(payload, default=str)

        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO security_events (
                        event_id, created_at, event_type, rule_id, asset_id, asset_role,
                        src_ip, dst_ip, protocol, severity, confidence, session_id, payload
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                    ON CONFLICT (event_id) DO NOTHING
                    """,
                    (
                        event.event_id,
                        created_at,
                        event.event_type,
                        event.rule_id,
                        event.asset_id,
                        event.asset_role,
                        event.src_ip,
                        event.dst_ip,
                        event.protocol,
                        event.severity,
                        event.confidence,
                        event.session_id,
                        payload_json,
                    ),
                )
                conn.commit()
