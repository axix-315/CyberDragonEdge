#!/usr/bin/env python3
"""
Send realistic ICS test traffic on loopback for CyberDragon dashboard testing.

Must run as root: sudo .venv/bin/python scripts/send_test_traffic.py
Sends to 127.0.0.1 on loopback – never leaves the machine.
"""
from __future__ import annotations

import sys
import time

from scapy.all import IP, TCP, Raw, send  # type: ignore[import-untyped]


def send_modbus_read_holding_registers() -> None:
    """Modbus TCP: Read Holding Registers (function code 0x03)."""
    modbus_payload = b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x0A"
    pkt = (
        IP(src="127.0.0.100", dst="127.0.0.10")
        / TCP(sport=49152, dport=502, flags="PA")
        / Raw(load=modbus_payload)
    )
    send(pkt, verbose=False)
    print("[+] Sent Modbus Read Holding Registers (127.0.0.100 → 127.0.0.10:502)")


def send_modbus_write_single_coil() -> None:
    """Modbus TCP: Write Single Coil (function code 0x05)."""
    modbus_payload = b"\x00\x02\x00\x00\x00\x06\x01\x05\x00\x01\xFF\x00"
    pkt = (
        IP(src="127.0.0.50", dst="127.0.0.10")
        / TCP(sport=49153, dport=502, flags="PA")
        / Raw(load=modbus_payload)
    )
    send(pkt, verbose=False)
    print("[+] Sent Modbus Write Single Coil (127.0.0.50 → 127.0.0.10:502)")


def send_dnp3_session() -> None:
    """DNP3 TCP: start bytes 0x05 0x64 + minimal header."""
    dnp3_payload = b"\x05\x64\x05\xC0\x01\x00\x02\x00\xE5\xC4"
    pkt = (
        IP(src="127.0.0.200", dst="127.0.0.20")
        / TCP(sport=49200, dport=20000, flags="PA")
        / Raw(load=dnp3_payload)
    )
    send(pkt, verbose=False)
    print("[+] Sent DNP3 session (127.0.0.200 → 127.0.0.20:20000)")


def send_opcua_hello() -> None:
    """OPC-UA TCP: HELLO message (HELF + size + minimal fields)."""
    opcua_payload = b"HELF\x1C\x00\x00\x00" + b"\x00" * 20
    pkt = (
        IP(src="127.0.1.100", dst="127.0.1.10")
        / TCP(sport=49300, dport=4840, flags="PA")
        / Raw(load=opcua_payload)
    )
    send(pkt, verbose=False)
    print("[+] Sent OPC-UA Hello (127.0.1.100 → 127.0.1.10:4840)")


def main() -> None:
    print("=== CyberDragon Test Traffic Generator ===")
    print("Sending ICS packets on loopback...\n")

    for i in range(3):
        send_modbus_read_holding_registers()
        time.sleep(0.3)
        send_modbus_write_single_coil()
        time.sleep(0.3)
        send_dnp3_session()
        time.sleep(0.3)
        send_opcua_hello()
        time.sleep(0.5)
        print(f"--- Round {i + 1}/3 complete ---\n")

    print("Done. Refresh dashboard at http://127.0.0.1:8000")


if __name__ == "__main__":
    if __import__("os").geteuid() != 0:
        print("ERROR: Run as root: sudo .venv/bin/python scripts/send_test_traffic.py")
        sys.exit(1)
    main()
