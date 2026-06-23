from __future__ import annotations

from datetime import datetime, timezone

from edge.fingerprint.models import Asset
from edge.fingerprint.store import InMemoryAssetStore


def test_in_memory_store_add_and_get_by_ip() -> None:
    store = InMemoryAssetStore()
    asset = Asset(
        ip="192.168.1.10",
        mac=None,
        vendor=None,
        protocols=frozenset({"MODBUS"}),
        first_seen=datetime.now(timezone.utc),
        last_seen=datetime.now(timezone.utc),
    )
    store.add_or_update(asset)
    assert store.get_by_ip("192.168.1.10") == asset
    assert store.get_by_ip("192.168.1.11") is None


def test_in_memory_store_update_replaces_by_ip() -> None:
    store = InMemoryAssetStore()
    ts = datetime.now(timezone.utc)
    store.add_or_update(
        Asset(
            ip="10.0.0.1",
            mac=None,
            vendor=None,
            protocols=frozenset({"MODBUS"}),
            first_seen=ts,
            last_seen=ts,
        )
    )
    updated = Asset(
        ip="10.0.0.1",
        mac="00:50:C2:00:00:00",
        vendor="Schneider",
        protocols=frozenset({"MODBUS", "DNP3"}),
        first_seen=ts,
        last_seen=ts,
    )
    store.add_or_update(updated)
    assert store.get_by_ip("10.0.0.1") == updated


def test_in_memory_store_list_all() -> None:
    store = InMemoryAssetStore()
    ts = datetime.now(timezone.utc)
    a1 = Asset("1.1.1.1", None, None, frozenset(), ts, ts)
    a2 = Asset("2.2.2.2", None, None, frozenset(), ts, ts)
    store.add_or_update(a1)
    store.add_or_update(a2)
    all_ = store.list_all()
    assert len(all_) == 2
    assert {a.ip for a in all_} == {"1.1.1.1", "2.2.2.2"}
