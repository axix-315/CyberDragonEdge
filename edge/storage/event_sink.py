"""
PostgreSQL sink for protocol events.

Writes each ProtocolEvent to the events table so the dashboard Events tab
can show recent activity.
"""
from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

import psycopg

from edge.parsers.models import Dnp3Event, GenericIcsEvent, ModbusEvent, OpcUaEvent, ProtocolEvent

from .config import PostgresConfig


class PostgresEventSink:
    """
    Writes protocol events to the PostgreSQL events table.

    Implements ProtocolEventSink. Safe to use from the capture thread;
    each event is committed in its own connection.
    """

    def __init__(self, config: PostgresConfig) -> None:
        self._config = config

    @contextmanager
    def _connect(self) -> Iterator[psycopg.Connection]:
        with psycopg.connect(self._config.connection_string()) as conn:
            yield conn

    def handle_event(self, event: ProtocolEvent) -> None:
        """Insert one event into the events table."""
        created_at = event.timestamp
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        payload = _event_payload(event)
        payload_json = json.dumps(payload) if payload else None
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO events (created_at, src_ip, dst_ip, protocol, payload)
                    VALUES (%s, %s, %s, %s, %s::jsonb)
                    """,
                    (
                        created_at,
                        event.src_ip,
                        event.dst_ip,
                        event.protocol.value,
                        payload_json,
                    ),
                )
                conn.commit()


def _event_payload(event: ProtocolEvent) -> dict[str, Any]:
    """Extra fields to store in events.payload JSONB (including deep semantic)."""
    base: dict[str, Any] = {}
    if isinstance(event, ModbusEvent):
        base = {
            "function_code": event.function_code,
            "action_type": event.action_type,
            "is_control": event.is_control,
            "safety_impact": event.safety_impact,
            "object_reference": event.object_reference,
            "exception_code": event.exception_code,
        }
    elif isinstance(event, Dnp3Event):
        base = {
            "is_master_to_outstation": event.is_master_to_outstation,
            "function_code": event.function_code,
            "action_type": event.action_type,
            "is_control": event.is_control,
            "safety_impact": event.safety_impact,
            "object_group": event.object_group,
            "variation": event.variation,
        }
    elif isinstance(event, OpcUaEvent):
        base = {
            "message_type": event.message_type,
            "action_type": event.action_type,
            "is_control": event.is_control,
            "safety_impact": event.safety_impact,
            "anonymous_access": event.anonymous_access,
        }
    elif isinstance(event, GenericIcsEvent):
        base = {
            "message_type": event.message_type,
            "action_type": event.action_type,
            "is_control": False,
            "safety_impact": False,
        }
    # Keep is_control/safety_impact even when False so UI can show "No"
    return {k: v for k, v in base.items() if v is not None or k in ("is_control", "safety_impact")}
