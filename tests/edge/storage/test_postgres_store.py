from __future__ import annotations

from datetime import datetime, timezone

import pytest

from edge.fingerprint.models import Asset
from edge.storage.postgres_store import PostgresAssetStore


def test_row_to_asset_with_list_protocols() -> None:
    row = (
        "192.168.1.1",
        "00:50:C2:00:00:00",
        "Schneider",
        ["MODBUS", "DNP3"],
        datetime(2025, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        datetime(2025, 1, 2, 12, 0, 0, tzinfo=timezone.utc),
    )
    asset = PostgresAssetStore._row_to_asset(row)
    assert asset.ip == "192.168.1.1"
    assert asset.mac == "00:50:C2:00:00:00"
    assert asset.vendor == "Schneider"
    assert asset.protocols == frozenset({"MODBUS", "DNP3"})
    assert asset.first_seen == row[4]
    assert asset.last_seen == row[5]


def test_row_to_asset_with_json_string_protocols() -> None:
    row = (
        "10.0.0.1",
        None,
        None,
        '["OPCUA"]',
        datetime(2025, 1, 1, tzinfo=timezone.utc),
        datetime(2025, 1, 1, tzinfo=timezone.utc),
    )
    asset = PostgresAssetStore._row_to_asset(row)
    assert asset.protocols == frozenset({"OPCUA"})


@pytest.mark.skipif(
    not __import__("os").environ.get("EDGE_TEST_POSTGRES_URL"),
    reason="Set EDGE_TEST_POSTGRES_URL to run Postgres integration tests",
)
def test_postgres_store_roundtrip() -> None:
    import os
    from edge.storage.config import PostgresConfig
    from edge.storage.postgres_store import PostgresAssetStore

    url = os.environ["EDGE_TEST_POSTGRES_URL"]
    if not url.startswith("postgresql://"):
        pytest.skip("EDGE_TEST_POSTGRES_URL must be postgresql://...")
    env_backup = os.environ.get("EDGE_DATABASE_URL")
    try:
        os.environ["EDGE_DATABASE_URL"] = url
        config = PostgresConfig.from_env()
    finally:
        if env_backup is not None:
            os.environ["EDGE_DATABASE_URL"] = env_backup
        else:
            os.environ.pop("EDGE_DATABASE_URL", None)
    store = PostgresAssetStore(config)
    store.ensure_schema()

    ts = datetime.now(timezone.utc)
    asset = Asset(
        ip="198.51.100.99",
        mac="00:50:C2:11:22:33",
        vendor="TestVendor",
        protocols=frozenset({"MODBUS"}),
        first_seen=ts,
        last_seen=ts,
    )
    store.add_or_update(asset)
    got = store.get_by_ip("198.51.100.99")
    assert got is not None
    assert got.ip == asset.ip
    assert got.mac == asset.mac
    assert got.vendor == asset.vendor
    assert got.protocols == asset.protocols

    store.add_or_update(asset.with_protocol_added("DNP3"))
    got2 = store.get_by_ip("198.51.100.99")
    assert got2 is not None
    assert got2.protocols == frozenset({"MODBUS", "DNP3"})

    all_ = store.list_all()
    assert any(a.ip == "198.51.100.99" for a in all_)
