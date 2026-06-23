from __future__ import annotations

from datetime import datetime, timezone

from edge.capture.interfaces import PacketMetadata
from edge.parsers.expansion import create_expansion_parsers
from edge.parsers.models import Protocol


def _pkt(dst_port: int) -> PacketMetadata:
    return PacketMetadata(
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        src_ip="10.0.0.1",
        src_port=50000,
        dst_ip="10.0.0.2",
        dst_port=dst_port,
        ip_protocol="TCP",
        raw_bytes=b"\x01\x02\x03\x04",
    )


def test_expansion_parsers_detect_known_ports() -> None:
    parsers = create_expansion_parsers()
    checks = {
        44818: Protocol.ETHERNET_IP,
        2404: Protocol.IEC104,
        102: Protocol.S7,
        47808: Protocol.BACNET,
        34964: Protocol.PROFINET,
    }
    for port, expected in checks.items():
        matched = None
        for p in parsers:
            matched = p.parse(_pkt(port))
            if matched is not None:
                break
        assert matched is not None
        assert matched.protocol == expected
