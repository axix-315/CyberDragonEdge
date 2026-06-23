from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List

from edge.capture.interfaces import PacketMetadata
from edge.parsers.dnp3 import DNP3_TCP_PORT, Dnp3TcpParser
from edge.parsers.interfaces import ParsingPacketSink, ProtocolEventSink
from edge.parsers.modbus import MODBUS_TCP_PORT, ModbusTcpParser
from edge.parsers.models import Protocol, ProtocolEvent
from edge.parsers.opcua import OPCUA_TCP_PORT, OpcUaTcpParser


@dataclass(slots=True)
class CollectingEventSink(ProtocolEventSink):
    events: List[ProtocolEvent]

    def handle_event(self, event: ProtocolEvent) -> None:
        self.events.append(event)


def _build_packet(payload: bytes, src_port: int, dst_port: int) -> PacketMetadata:
    return PacketMetadata(
        timestamp=datetime.now(timezone.utc),
        src_ip="192.0.2.1",
        src_port=src_port,
        dst_ip="192.0.2.2",
        dst_port=dst_port,
        ip_protocol="TCP",
        raw_bytes=payload,
    )


def test_parsing_packet_sink_emits_single_event_per_packet() -> None:
    parsers = [ModbusTcpParser(), Dnp3TcpParser(), OpcUaTcpParser()]
    sink = CollectingEventSink(events=[])
    packet_sink = ParsingPacketSink(parsers=parsers, event_sink=sink)

    modbus_payload = b"\x00\x01\x00\x00\x00\x06\x11\x03"
    dnp3_payload = b"\x05\x64\x01\x02"
    opcua_payload = b"HELF" + b"\x1C\x00\x00\x00"

    packets = [
        _build_packet(modbus_payload, src_port=12345, dst_port=MODBUS_TCP_PORT),
        _build_packet(dnp3_payload, src_port=12345, dst_port=DNP3_TCP_PORT),
        _build_packet(opcua_payload, src_port=12345, dst_port=OPCUA_TCP_PORT),
    ]

    for packet in packets:
        packet_sink.handle_packet(packet)

    assert len(sink.events) == 3
    protocols = {event.protocol for event in sink.events}
    assert protocols == {Protocol.MODBUS, Protocol.DNP3, Protocol.OPCUA}

