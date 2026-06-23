from __future__ import annotations

from pathlib import Path

from edge.fingerprint.oui import (
    load_oui_file,
    normalize_mac_prefix,
    OuiResolver,
)


def test_normalize_mac_prefix_removes_separators() -> None:
    assert normalize_mac_prefix("00:50:C2:11:22:33") == "0050C2"
    assert normalize_mac_prefix("00-50-C2") == "0050C2"
    assert normalize_mac_prefix("0050C2") == "0050C2"


def test_normalize_mac_prefix_uppercase() -> None:
    assert normalize_mac_prefix("00:1a:2b:00:00:00") == "001A2B"


def test_load_oui_file_parses_entries() -> None:
    path = Path(__file__).resolve().parent.parent.parent / "data" / "oui_sample.txt"
    oui_map = load_oui_file(path)
    assert "0050C2" in oui_map
    assert "001A2B" in oui_map
    assert "Schneider" in oui_map["0050C2"] or "Electric" in oui_map["0050C2"]


def test_load_oui_file_missing_returns_empty() -> None:
    oui_map = load_oui_file(Path("/nonexistent/oui.txt"))
    assert oui_map == {}


def test_oui_resolver_lookup_returns_vendor() -> None:
    path = Path(__file__).resolve().parent.parent.parent / "data" / "oui_sample.txt"
    resolver = OuiResolver.from_path(path)
    assert resolver.lookup("00:50:C2:AA:BB:CC") is not None
    assert "Schneider" in resolver.lookup("00:50:C2:AA:BB:CC") or "Electric" in resolver.lookup("00:50:C2:AA:BB:CC")


def test_oui_resolver_lookup_unknown_returns_none() -> None:
    resolver = OuiResolver(oui_map={"0050C2": "Known"})
    assert resolver.lookup("FF:FF:FF:00:00:00") is None


def test_oui_resolver_short_mac_returns_none() -> None:
    resolver = OuiResolver(oui_map={"0050C2": "Known"})
    assert resolver.lookup("00:50") is None
