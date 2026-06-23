from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock

from edge.fingerprint.engine import FingerprintEngine
from edge.fingerprint.models import Asset
from edge.fingerprint.oui import OuiResolver
from edge.fingerprint.store import InMemoryAssetStore
from edge.asset.inventory import AssetInventory, AssetInventoryHint
from edge.parsers.models import Dnp3Event, ModbusEvent, Protocol


def test_engine_creates_assets_for_src_and_dst() -> None:
    store = InMemoryAssetStore()
    engine = FingerprintEngine(store=store, oui_resolver=OuiResolver())
    ts = datetime.now(timezone.utc)
    event = ModbusEvent(
        timestamp=ts,
        src_ip="192.168.1.10",
        src_port=12345,
        dst_ip="192.168.1.20",
        dst_port=502,
        protocol=Protocol.MODBUS,
        function_code=3,
    )
    engine.handle_event(event)
    assets = store.list_all()
    assert len(assets) == 2
    ips = {a.ip for a in assets}
    assert ips == {"192.168.1.10", "192.168.1.20"}
    for a in assets:
        assert a.protocols == frozenset({"MODBUS"})
        assert a.first_seen == ts
        assert a.last_seen == ts


def test_engine_deduplicates_by_ip_and_merges_protocols() -> None:
    store = InMemoryAssetStore()
    engine = FingerprintEngine(store=store, oui_resolver=OuiResolver())
    ts = datetime.now(timezone.utc)
    engine.handle_event(
        ModbusEvent(
            timestamp=ts,
            src_ip="10.0.0.1",
            src_port=50000,
            dst_ip="10.0.0.2",
            dst_port=502,
            protocol=Protocol.MODBUS,
            function_code=3,
        )
    )
    later = datetime.now(timezone.utc)
    engine.handle_event(
        Dnp3Event(
            timestamp=later,
            src_ip="10.0.0.1",
            src_port=50001,
            dst_ip="10.0.0.3",
            dst_port=20000,
            protocol=Protocol.DNP3,
        )
    )
    a1 = store.get_by_ip("10.0.0.1")
    assert a1 is not None
    assert a1.protocols == frozenset({"MODBUS", "DNP3"})
    assert a1.first_seen == ts
    assert a1.last_seen == later


def test_engine_resolves_vendor_when_mac_present() -> None:
    store = InMemoryAssetStore()
    oui = OuiResolver(oui_map={"0050C2": "Schneider Electric"})
    engine = FingerprintEngine(store=store, oui_resolver=oui)
    ts = datetime.now(timezone.utc)
    event = ModbusEvent(
        timestamp=ts,
        src_ip="192.168.1.1",
        src_port=502,
        dst_ip="192.168.1.2",
        dst_port=12345,
        protocol=Protocol.MODBUS,
        function_code=1,
        src_mac="00:50:C2:AA:BB:CC",
        dst_mac=None,
    )
    engine.handle_event(event)
    with_mac = store.get_by_ip("192.168.1.1")
    without_mac = store.get_by_ip("192.168.1.2")
    assert with_mac is not None
    assert with_mac.mac == "00:50:C2:AA:BB:CC"
    assert with_mac.vendor == "Schneider Electric"
    assert without_mac is not None
    assert without_mac.mac is None
    assert without_mac.vendor is None


def test_engine_enriches_role_and_criticality() -> None:
    store = InMemoryAssetStore()
    engine = FingerprintEngine(store=store, oui_resolver=OuiResolver())
    ts = datetime.now(timezone.utc)
    event = ModbusEvent(
        timestamp=ts,
        src_ip="192.168.1.50",
        src_port=35000,
        dst_ip="192.168.1.60",
        dst_port=502,
        protocol=Protocol.MODBUS,
        function_code=3,
    )
    engine.handle_event(event)

    dst = store.get_by_ip("192.168.1.60")
    src = store.get_by_ip("192.168.1.50")
    assert dst is not None and src is not None
    assert dst.inferred_role == "PLC"
    assert dst.criticality == "CRITICAL"
    assert dst.role_confidence >= 0.9
    assert src.inferred_role in {"HMI", "ENG_WORKSTATION"}


def test_engine_emits_model_and_firmware_delta_audit_events() -> None:
    store = InMemoryAssetStore()
    audit = MagicMock()
    engine = FingerprintEngine(store=store, oui_resolver=OuiResolver(), audit_logger=audit)
    ts = datetime.now(timezone.utc)
    first = ModbusEvent(
        timestamp=ts,
        src_ip="10.10.10.1",
        src_port=12345,
        dst_ip="10.10.10.2",
        dst_port=502,
        protocol=Protocol.MODBUS,
        function_code=1,
        src_mac="00:50:C2:AA:AA:AA",
    )
    second = ModbusEvent(
        timestamp=ts,
        src_ip="10.10.10.1",
        src_port=12346,
        dst_ip="10.10.10.2",
        dst_port=502,
        protocol=Protocol.MODBUS,
        function_code=1,
        src_mac="00:50:C2:BB:BB:BB",
    )

    engine.handle_event(first)
    audit.log.reset_mock()
    engine.handle_event(second)

    calls = [c.args[0] for c in audit.log.call_args_list]
    assert "asset_firmware_delta" in calls


def test_engine_applies_inventory_hint_over_signal_inference() -> None:
    store = InMemoryAssetStore()
    inv = AssetInventory(
        hints=(
            AssetInventoryHint(
                ip="172.21.0.50",
                role="ENG_WORKSTATION",
                criticality="HIGH",
                model_hint="ENGINEERING_STATION_V1",
                firmware_hint="NA",
                role_confidence=0.99,
            ),
        )
    )
    engine = FingerprintEngine(store=store, oui_resolver=OuiResolver(), inventory=inv)
    ts = datetime.now(timezone.utc)
    event = ModbusEvent(
        timestamp=ts,
        src_ip="172.21.0.40",
        src_port=35000,
        dst_ip="172.21.0.50",
        dst_port=502,
        protocol=Protocol.MODBUS,
        function_code=3,
    )
    engine.handle_event(event)
    dst = store.get_by_ip("172.21.0.50")
    assert dst is not None
    assert dst.inferred_role == "ENG_WORKSTATION"
    assert dst.criticality == "HIGH"
    assert dst.model_hint == "ENGINEERING_STATION_V1"
    assert dst.role_confidence >= 0.99


def test_engine_emits_inventory_drift_audit_events() -> None:
    store = InMemoryAssetStore()
    audit = MagicMock()
    inv = AssetInventory(
        hints=(
            AssetInventoryHint(
                ip="172.21.0.60",
                role="ENG_WORKSTATION",
                criticality="HIGH",
            ),
        )
    )
    engine = FingerprintEngine(store=store, oui_resolver=OuiResolver(), inventory=inv, audit_logger=audit)
    ts = datetime.now(timezone.utc)
    event = ModbusEvent(
        timestamp=ts,
        src_ip="172.21.0.40",
        src_port=35000,
        dst_ip="172.21.0.60",
        dst_port=502,
        protocol=Protocol.MODBUS,
        function_code=3,
    )
    engine.handle_event(event)
    calls = [c.args[0] for c in audit.log.call_args_list]
    assert "asset_inventory_drift_role" in calls
    assert "asset_inventory_drift_criticality" in calls


def test_engine_history_refines_role_confidence_upward() -> None:
    store = InMemoryAssetStore()
    engine = FingerprintEngine(store=store, oui_resolver=OuiResolver())
    ts = datetime.now(timezone.utc)
    event = ModbusEvent(
        timestamp=ts,
        src_ip="192.168.10.1",
        src_port=33000,
        dst_ip="192.168.10.2",
        dst_port=502,
        protocol=Protocol.MODBUS,
        function_code=3,
    )
    engine.handle_event(event)
    first = store.get_by_ip("192.168.10.2")
    assert first is not None
    first_conf = first.role_confidence
    engine.handle_event(event)
    second = store.get_by_ip("192.168.10.2")
    assert second is not None
    assert second.role_confidence >= first_conf
