from __future__ import annotations

import json
from contextlib import contextmanager
from typing import Iterator

import psycopg

from edge.session.models import SessionSnapshot

from .config import PostgresConfig


class PostgresSessionSink:
    """Persist live session snapshots into PostgreSQL."""

    def __init__(self, config: PostgresConfig) -> None:
        self._config = config

    @contextmanager
    def _connect(self) -> Iterator[psycopg.Connection]:
        with psycopg.connect(self._config.connection_string()) as conn:
            yield conn

    def handle_session_snapshot(self, snapshot: SessionSnapshot) -> None:
        flags_json = json.dumps(list(snapshot.flags))
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO sessions (
                        session_id, src_ip, dst_ip, src_port, dst_port, protocol,
                        operation, function_code, register_addr, packet_count, byte_count,
                        duration_seconds, first_seen, last_seen, flags
                    )
                    VALUES (
                        %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s,
                        %s, %s, %s, %s::jsonb
                    )
                    ON CONFLICT (session_id) DO UPDATE SET
                        packet_count = EXCLUDED.packet_count,
                        byte_count = EXCLUDED.byte_count,
                        duration_seconds = EXCLUDED.duration_seconds,
                        operation = EXCLUDED.operation,
                        function_code = EXCLUDED.function_code,
                        register_addr = EXCLUDED.register_addr,
                        last_seen = EXCLUDED.last_seen,
                        flags = EXCLUDED.flags
                    """,
                    (
                        snapshot.session_id,
                        snapshot.src_ip,
                        snapshot.dst_ip,
                        snapshot.src_port,
                        snapshot.dst_port,
                        snapshot.protocol.value,
                        snapshot.operation,
                        snapshot.function_code,
                        snapshot.register_addr,
                        snapshot.packet_count,
                        snapshot.byte_count,
                        snapshot.duration_seconds,
                        snapshot.first_seen,
                        snapshot.last_seen,
                        flags_json,
                    ),
                )
                conn.commit()

    def handle_session_expired(self, snapshot: SessionSnapshot) -> None:
        # Keep final snapshot row; no delete required.
        self.handle_session_snapshot(snapshot)
