from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List

from scapy.all import IP, TCP, Packet  # type: ignore[import-untyped]

from edge.capture.interfaces import PacketMetadata, PacketSink
from edge.capture.scapy_capture import ICS_TCP_PORTS, ScapyCaptureConfig, ScapyPacketCapture


@dataclass(slots=True)
class CollectingSink(PacketSink):
    packets: List[PacketMetadata]

    def handle_packet(self, packet: PacketMetadata) -> None:
        self.packets.append(packet)


def _build_packet(src_port: int, dst_port: int) -> Packet:
    return IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=src_port, dport=dst_port)


def test_process_packets_filters_non_monitored_ports() -> None:
    """Ports outside ICS + metadata allow-list are dropped (port 80 is monitored for IT/IIoT)."""
    sink = CollectingSink(packets=[])
    capture = ScapyPacketCapture(
        config=ScapyCaptureConfig(interface="lo"),
        sink=sink,
    )

    packets = [
        _build_packet(12345, 9999),
        _build_packet(9999, 12345),
    ]

    capture.process_packets(packets)

    assert sink.packets == []


def test_process_packets_accepts_ics_ports() -> None:
    sink = CollectingSink(packets=[])
    capture = ScapyPacketCapture(
        config=ScapyCaptureConfig(interface="lo"),
        sink=sink,
    )

    test_port = ICS_TCP_PORTS[0]
    packet = _build_packet(src_port=test_port, dst_port=8080)

    capture.process_packets([packet])

    assert len(sink.packets) == 1
    metadata = sink.packets[0]
    assert metadata.src_ip == "10.0.0.1"
    assert metadata.dst_ip == "10.0.0.2"
    assert metadata.src_port == test_port
    assert metadata.ip_protocol == "TCP"
    assert isinstance(metadata.timestamp, datetime)
    assert metadata.timestamp.tzinfo is timezone.utc
    assert isinstance(metadata.raw_bytes, bytes)
