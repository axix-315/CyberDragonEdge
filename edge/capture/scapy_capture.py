from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from threading import Event, Thread
from typing import Final, Iterable, Optional

from scapy.all import IP, TCP, UDP, Packet, sniff  # type: ignore[import-untyped]

_log = logging.getLogger("cyberdragon.capture")

from .interfaces import PacketCaptureService, PacketMetadata, PacketSink


ICS_TCP_PORTS: Final[tuple[int, ...]] = (502, 20000, 4840)
# IT/IIoT metadata ports so collector can see RDP, SSH, SMB, DNS, NTP, HTTP, MQTT, AMQP, etc.
METADATA_TCP_PORTS: Final[tuple[int, ...]] = (22, 80, 389, 443, 445, 1883, 3389, 5672, 8883)
METADATA_UDP_PORTS: Final[tuple[int, ...]] = (53, 123)
ALL_CAPTURE_TCP_PORTS: Final[tuple[int, ...]] = ICS_TCP_PORTS + METADATA_TCP_PORTS


@dataclass(slots=True)
class ScapyCaptureConfig:
    """Configuration for the Scapy-based capture implementation."""

    interface: str
    snaplen: int = 256
    promisc: bool = True


class ScapyPacketCapture(PacketCaptureService):
    """
    Passive-only packet capture based on libpcap via Scapy.

    This implementation enforces a BPF filter limited to TCP
    traffic for Modbus, DNP3, and OPC-UA well-known ports.
    """

    def __init__(self, config: ScapyCaptureConfig, sink: PacketSink) -> None:
        self._config = config
        self._sink = sink
        self._stop_event = Event()
        self._thread: Optional[Thread] = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = Thread(target=self._run_sniffer, name="scapy-capture", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def process_packets(self, packets: Iterable[Packet]) -> None:
        """
        Process pre-captured packets. Intended for testing and offline analysis.
        """
        for packet in packets:
            self._handle_packet(packet)

    def _run_sniffer(self) -> None:
        tcp_ports = " or ".join(f"tcp port {p}" for p in ALL_CAPTURE_TCP_PORTS)
        udp_ports = " or ".join(f"udp port {p}" for p in METADATA_UDP_PORTS)
        bpf_filter = f"({tcp_ports}) or ({udp_ports})"
        _log.info("Capture starting on %s", self._config.interface)
        try:
            while not self._stop_event.is_set():
                sniff(
                    iface=self._config.interface,
                    prn=self._handle_packet,
                    filter=bpf_filter,
                    store=False,
                    promisc=self._config.promisc,
                    timeout=1,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
        except PermissionError:
            import sys
            _py = getattr(sys, "executable", "python")
            _log.error(
                "Permission denied: run as root or use cap_net_raw. "
                "One-time fix: sudo setcap cap_net_raw,cap_net_admin=eip %s (or run scripts/setup_capture_capability.sh)",
                _py,
            )
        except Exception as e:
            _log.error("Capture thread error: %s", e)

    def _handle_packet(self, packet: Packet) -> None:
        if not packet.haslayer(IP):
            return
        ip_layer = packet[IP]
        timestamp = datetime.now(timezone.utc)

        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            src_port = int(tcp_layer.sport)
            dst_port = int(tcp_layer.dport)
            if src_port not in ALL_CAPTURE_TCP_PORTS and dst_port not in ALL_CAPTURE_TCP_PORTS:
                return
            try:
                raw_bytes = bytes(tcp_layer.payload)
            except Exception:
                return
            metadata = PacketMetadata(
                timestamp=timestamp,
                src_ip=str(ip_layer.src),
                src_port=src_port,
                dst_ip=str(ip_layer.dst),
                dst_port=dst_port,
                ip_protocol="TCP",
                raw_bytes=raw_bytes,
            )
            self._sink.handle_packet(metadata)
        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            src_port = int(udp_layer.sport)
            dst_port = int(udp_layer.dport)
            if src_port not in METADATA_UDP_PORTS and dst_port not in METADATA_UDP_PORTS:
                return
            try:
                raw_bytes = bytes(udp_layer.payload)
            except Exception:
                return
            metadata = PacketMetadata(
                timestamp=timestamp,
                src_ip=str(ip_layer.src),
                src_port=src_port,
                dst_ip=str(ip_layer.dst),
                dst_port=dst_port,
                ip_protocol="UDP",
                raw_bytes=raw_bytes,
            )
            self._sink.handle_packet(metadata)
