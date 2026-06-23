"""
Composite packet sink: runs OT parsers first, then IT/IIoT metadata dispatcher.

So both OT events (Modbus, DNP3, OPC-UA) and metadata events (RDP, SSH, SMB, DNS,
MQTT, etc.) are written to the events table and show in the dashboard.
"""
from __future__ import annotations

from edge.capture.interfaces import PacketMetadata, PacketSink


class MetadataCompositeSink(PacketSink):
    """
    For each packet: (1) forward to OT parsing sink, (2) run metadata dispatcher,
    and if a metadata event is produced, send it to the metadata event sink.
    """

    def __init__(
        self,
        parsing_sink: PacketSink,
        metadata_dispatcher: object,
        metadata_event_sink: object,
        fingerprint_engine: object = None,
    ) -> None:
        self._parsing_sink = parsing_sink
        self._metadata_dispatcher = metadata_dispatcher
        self._metadata_event_sink = metadata_event_sink
        self._fingerprint_engine = fingerprint_engine

    def handle_packet(self, packet: PacketMetadata) -> None:
        self._parsing_sink.handle_packet(packet)
        try:
            parse = getattr(self._metadata_dispatcher, "parse", None)
            if parse is None:
                return
            raw = packet.raw_bytes
            if not raw:
                return
            event = parse(
                raw,
                packet.src_ip,
                packet.dst_ip,
                packet.src_port,
                packet.dst_port,
            )
            if event is not None:
                handle = getattr(self._metadata_event_sink, "handle_metadata_event", None)
                if handle is not None:
                    handle(event, packet.timestamp)
                
                if self._fingerprint_engine is not None:
                    upsert = getattr(self._fingerprint_engine, "_upsert_endpoint", None)
                    if upsert is not None:
                        protocol_name = getattr(event, "protocol", "UNKNOWN")
                        upsert(ip=packet.src_ip, mac=None, seen_at=packet.timestamp, protocol_name=protocol_name)
                        upsert(ip=packet.dst_ip, mac=None, seen_at=packet.timestamp, protocol_name=protocol_name)
        except Exception:
            pass
