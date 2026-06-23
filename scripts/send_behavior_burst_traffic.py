#!/usr/bin/env python3
"""
Generate sustained high-frequency Modbus traffic on loopback to trigger
HIGH_POLLING_RATE_ANOMALY.

Run as root:
  sudo PYTHONPATH=. .venv/bin/python scripts/send_behavior_burst_traffic.py
"""
from __future__ import annotations

import argparse
import os
import sys
import time

from scapy.all import IP, Raw, TCP, send  # type: ignore[import-untyped]


def _build_modbus_read_payload(tx_id: int, start_addr: int = 0, quantity: int = 10) -> bytes:
    """
    Build Modbus/TCP Read Holding Registers (FC 0x03) request payload.

    MBAP:
      tx_id(2) + protocol_id(2=0) + length(2=6) + unit_id(1)
    PDU:
      fc(1=0x03) + start_addr(2) + quantity(2)
    """
    tx = tx_id & 0xFFFF
    return (
        tx.to_bytes(2, "big")
        + b"\x00\x00"
        + b"\x00\x06"
        + b"\x01"
        + b"\x03"
        + start_addr.to_bytes(2, "big")
        + quantity.to_bytes(2, "big")
    )


def run_burst(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    packets: int,
    interval_sec: float,
) -> None:
    print("=== CyberDragon Behavioral Burst Generator ===")
    print(f"Flow: {src_ip}:{src_port} -> {dst_ip}:{dst_port}")
    print(f"Packets: {packets}, interval: {interval_sec}s")
    print("Sending sustained burst to trigger behavior anomaly...\n")

    for i in range(packets):
        payload = _build_modbus_read_payload(tx_id=i, start_addr=(i % 100), quantity=10)
        pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=src_port, dport=dst_port, flags="PA") / Raw(load=payload)
        send(pkt, verbose=False)
        if interval_sec > 0:
            time.sleep(interval_sec)
        if (i + 1) % 25 == 0:
            print(f"[+] Sent {i + 1}/{packets} packets")

    print("\nDone.")
    print("Now open: http://127.0.0.1:8000/security-events")
    print("Look for rule: HIGH_POLLING_RATE_ANOMALY")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Send high-frequency Modbus burst traffic")
    parser.add_argument("--src-ip", default="127.0.0.50", help="Source IP")
    parser.add_argument("--dst-ip", default="127.0.0.10", help="Destination IP")
    parser.add_argument("--src-port", type=int, default=49500, help="Source TCP port")
    parser.add_argument("--dst-port", type=int, default=502, help="Destination TCP port")
    parser.add_argument("--packets", type=int, default=150, help="Number of packets to send")
    parser.add_argument(
        "--interval-ms",
        type=float,
        default=5.0,
        help="Delay between packets in milliseconds (lower = more bursty)",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if os.geteuid() != 0:
        print("ERROR: Run as root: sudo PYTHONPATH=. .venv/bin/python scripts/send_behavior_burst_traffic.py")
        sys.exit(1)

    run_burst(
        src_ip=args.src_ip,
        dst_ip=args.dst_ip,
        src_port=args.src_port,
        dst_port=args.dst_port,
        packets=max(1, args.packets),
        interval_sec=max(0.0, args.interval_ms) / 1000.0,
    )


if __name__ == "__main__":
    main()
