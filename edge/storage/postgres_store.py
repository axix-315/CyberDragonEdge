from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import datetime
from typing import Iterator

import psycopg

from edge.fingerprint.interfaces import AssetStore
from edge.fingerprint.models import Asset

from .config import PostgresConfig
from .migrate import run_migrations


class PostgresAssetStore(AssetStore):
    """
    PostgreSQL-backed AssetStore.

    Implements assets table; protocols stored as JSONB array.
    Call ensure_schema() once at startup (or use run_migrations).
    """

    def __init__(self, config: PostgresConfig) -> None:
        self._config = config

    def ensure_schema(self) -> None:
        """Run migrations to create or update schema. Safe to call at startup."""
        run_migrations(self._config)

    @contextmanager
    def _connect(self) -> Iterator[psycopg.Connection]:
        with psycopg.connect(self._config.connection_string()) as conn:
            yield conn

    def get_by_ip(self, ip: str) -> Asset | None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT
                        ip, mac, vendor, protocols, first_seen, last_seen,
                        inferred_role, criticality, model_hint, firmware_hint, role_confidence
                    FROM assets WHERE ip = %s
                    """,
                    (ip,),
                )
                row = cur.fetchone()
        if row is None:
            return None
        return self._row_to_asset(row)

    def add_or_update(self, asset: Asset) -> None:
        protocols_json = json.dumps(sorted(asset.protocols))
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO assets (
                        ip, mac, vendor, protocols, first_seen, last_seen,
                        inferred_role, criticality, model_hint, firmware_hint, role_confidence
                    )
                    VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (ip) DO UPDATE SET
                        mac = EXCLUDED.mac,
                        vendor = EXCLUDED.vendor,
                        protocols = EXCLUDED.protocols,
                        first_seen = LEAST(assets.first_seen, EXCLUDED.first_seen),
                        last_seen = GREATEST(assets.last_seen, EXCLUDED.last_seen),
                        inferred_role = EXCLUDED.inferred_role,
                        criticality = EXCLUDED.criticality,
                        model_hint = EXCLUDED.model_hint,
                        firmware_hint = EXCLUDED.firmware_hint,
                        role_confidence = EXCLUDED.role_confidence
                    """,
                    (
                        asset.ip,
                        asset.mac,
                        asset.vendor,
                        protocols_json,
                        asset.first_seen,
                        asset.last_seen,
                        asset.inferred_role,
                        asset.criticality,
                        asset.model_hint,
                        asset.firmware_hint,
                        asset.role_confidence,
                    ),
                )
                conn.commit()

    def list_all(self) -> list[Asset]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT
                        ip, mac, vendor, protocols, first_seen, last_seen,
                        inferred_role, criticality, model_hint, firmware_hint, role_confidence
                    FROM assets ORDER BY ip
                    """
                )
                rows = cur.fetchall()
        return [self._row_to_asset(row) for row in rows]

    @staticmethod
    def _row_to_asset(row: tuple) -> Asset:
        # Support legacy 6-tuple rows (tests, old queries) and full 11-tuple from SELECT.
        if len(row) == 6:
            ip, mac, vendor, protocols_val, first_seen, last_seen = row
            inferred_role = criticality = model_hint = firmware_hint = role_confidence = None
        elif len(row) == 11:
            (
                ip,
                mac,
                vendor,
                protocols_val,
                first_seen,
                last_seen,
                inferred_role,
                criticality,
                model_hint,
                firmware_hint,
                role_confidence,
            ) = row
        else:
            raise ValueError(f"Unexpected assets row length {len(row)} (expected 6 or 11)")
        if isinstance(protocols_val, str):
            protocols_set = frozenset(json.loads(protocols_val))
        else:
            protocols_set = frozenset(protocols_val)
        return Asset(
            ip=ip,
            mac=mac,
            vendor=vendor,
            protocols=protocols_set,
            first_seen=first_seen,
            last_seen=last_seen,
            inferred_role=inferred_role or "UNKNOWN",
            criticality=criticality or "LOW",
            model_hint=model_hint,
            firmware_hint=firmware_hint,
            role_confidence=float(role_confidence or 0.0),
        )
