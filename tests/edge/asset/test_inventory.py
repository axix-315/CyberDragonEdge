from __future__ import annotations

from pathlib import Path

from edge.asset.inventory import load_asset_inventory


def test_load_asset_inventory_missing_file() -> None:
    inv = load_asset_inventory(Path("/tmp/does-not-exist-inventory.yaml"))
    assert inv.lookup(ip="1.1.1.1", mac=None) is None


def test_load_asset_inventory_matches_ip_and_mac(tmp_path: Path) -> None:
    p = tmp_path / "inventory.yaml"
    p.write_text(
        """
assets:
  - ip: 10.0.0.10
    role: PLC
    criticality: CRITICAL
    role_confidence: 0.99
    approval_ticket: OT-INV-1
    owner: owner1
    reviewer: reviewer1
  - mac: "00:50:C2:AA:BB:CC"
    role: HMI
    criticality: HIGH
    approval_ticket: OT-INV-2
    owner: owner2
    reviewer: reviewer2
""",
        encoding="utf-8",
    )
    inv = load_asset_inventory(p)
    by_ip = inv.lookup(ip="10.0.0.10", mac=None)
    by_mac = inv.lookup(ip="10.0.0.77", mac="00:50:C2:AA:BB:CC")
    assert by_ip is not None and by_ip.role == "PLC"
    assert by_ip.criticality == "CRITICAL"
    assert by_mac is not None and by_mac.role == "HMI"


def test_load_asset_inventory_ignores_invalid_entries(tmp_path: Path) -> None:
    p = tmp_path / "inventory-invalid.yaml"
    p.write_text(
        """
assets:
  - ip: 10.0.0.10
    role: NOT_A_ROLE
    criticality: CRITICAL
    approval_ticket: OT-INV-1
  - ip: 10.0.0.11
    role: PLC
    criticality: EXTREME
    approval_ticket: OT-INV-2
  - ip: 10.0.0.12
    role: PLC
    criticality: CRITICAL
    role_confidence: 2.0
    approval_ticket: OT-INV-3
    owner: owner3
    reviewer: reviewer3
""",
        encoding="utf-8",
    )
    inv = load_asset_inventory(p)
    assert inv.lookup(ip="10.0.0.10", mac=None) is None
    assert inv.lookup(ip="10.0.0.11", mac=None) is None
    ok = inv.lookup(ip="10.0.0.12", mac=None)
    assert ok is not None
    assert ok.role_confidence == 1.0


def test_load_asset_inventory_requires_ticket_for_approved_entries(tmp_path: Path) -> None:
    p = tmp_path / "inventory-governance.yaml"
    p.write_text(
        """
assets:
  - ip: 10.0.0.50
    role: PLC
    criticality: CRITICAL
    approved: true
  - ip: 10.0.0.51
    role: PLC
    criticality: CRITICAL
    approved: true
    approval_ticket: OT-INV-5
    owner: ot.owner
    reviewer: sec.reviewer
""",
        encoding="utf-8",
    )
    inv = load_asset_inventory(p)
    assert inv.lookup(ip="10.0.0.50", mac=None) is None
    assert inv.lookup(ip="10.0.0.51", mac=None) is not None


def test_load_asset_inventory_requires_owner_reviewer_for_approved(tmp_path: Path) -> None:
    p = tmp_path / "inventory-owner-reviewer.yaml"
    p.write_text(
        """
assets:
  - ip: 10.0.0.60
    role: PLC
    criticality: CRITICAL
    approved: true
    approval_ticket: OT-INV-6
  - ip: 10.0.0.61
    role: PLC
    criticality: CRITICAL
    approved: true
    approval_ticket: OT-INV-7
    owner: ownerA
    reviewer: reviewerA
""",
        encoding="utf-8",
    )
    inv = load_asset_inventory(p)
    assert inv.lookup(ip="10.0.0.60", mac=None) is None
    assert inv.lookup(ip="10.0.0.61", mac=None) is not None
