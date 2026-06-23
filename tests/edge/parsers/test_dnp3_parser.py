from __future__ import annotations

from datetime import datetime, timezone

from edge.capture.interfaces import PacketMetadata
from edge.parsers.dnp3 import DNP3_START_BYTES, DNP3_TCP_PORT, Dnp3TcpParser
from edge.parsers.models import Protocol


def _build_packet(payload: bytes, src_port: int, dst_port: int) -> PacketMetadata:
    return PacketMetadata(
        timestamp=datetime.now(timezone.utc),
        src_ip="10.0.0.1",
        src_port=src_port,
        dst_ip="10.0.0.2",
        dst_port=dst_port,
        ip_protocol="TCP",
        raw_bytes=payload,
    )


def test_dnp3_parser_ignores_non_dnp3_ports() -> None:
    parser = Dnp3TcpParser()
    payload = b"\x05\x64\x01\x02"
    packet = _build_packet(payload=payload, src_port=80, dst_port=8080)

    event = parser.parse(packet)

    assert event is None


def test_dnp3_parser_detects_session_on_start_bytes() -> None:
    parser = Dnp3TcpParser()
    payload = bytes(DNP3_START_BYTES) + b"\x01\x02"
    packet = _build_packet(payload=payload, src_port=12345, dst_port=DNP3_TCP_PORT)

    event = parser.parse(packet)

    assert event is not None
    assert event.protocol is Protocol.DNP3
    assert event.src_ip == "10.0.0.1"
    assert event.dst_ip == "10.0.0.2"


def test_dnp3_parser_extracts_object_group_and_variation() -> None:
    parser = Dnp3TcpParser()
    # DNP3: 05 64 start, then header bytes; at offset 6: object group 1, variation 2
    payload = bytes(DNP3_START_BYTES) + b"\x00\x00\x00\x00\x01\x02\x00"
    packet = _build_packet(payload=payload, src_port=12345, dst_port=DNP3_TCP_PORT)

    event = parser.parse(packet)

    assert event is not None
    assert event.object_group == 1
    assert event.variation == 2

