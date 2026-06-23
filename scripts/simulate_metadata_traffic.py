#!/usr/bin/env python3
"""
Simulate real-time IT/IIoT traffic so the Edge collector can capture it and show it in the UI.

1. Start the Edge collector (capture on loopback):
   EDGE_CAPTURE_INTERFACE=lo PYTHONPATH=. python edge/main.py

2. On Linux, binding to ports 22, 80, 389 may require root. Run the simulator with:
   sudo PYTHONPATH=. python scripts/simulate_metadata_traffic.py
   Or (without sudo): high ports only (1883, 5672, 3389, 443, 445) will work.

3. Open http://127.0.0.1:8000/events — you should see RDP, SSH, SMB, DNS, HTTP, MQTT, etc.

Traffic is sent to 127.0.0.1 so capture on loopback (lo) will see it.
"""

from __future__ import annotations

import socket
import struct
import sys
import threading
import time

TARGET = "127.0.0.1"
INTERVAL = 2.5  # seconds between bursts

# Ports we'll send to (listeners must be bound in this script for TCP)
TCP_PORTS_PAYLOADS = [
    (22, b"SSH-2.0-OpenSSH_8.2p1 Ubuntu\r\n"),
    (80, b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    (445, bytes((0xFF, 0x53, 0x4D, 0x42)) + b"\x00" * 8),
    (3389, b"\x03\x00\x00\x0b\x06\xe0\x00\x00\x00\x00\x00"),
    (389, bytes([0x30, 0x0C, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00])),
    (1883, bytes([0x10, 0x00, 0x04])),
    (5672, b"AMQP\x00\x01\x00\x00"),
]

# Minimal TLS ClientHello with SNI "example.com" for HTTPS (port 443)
def _make_tls_client_hello():
    hostname = b"example.com"
    sni_list_len = 1 + 2 + len(hostname)
    sni_ext_data = struct.pack(">H", sni_list_len) + bytes([0]) + struct.pack(">H", len(hostname)) + hostname
    ext_len = 4 + len(sni_ext_data)
    hs_body = (
        b"\x03\x03" + b"\x00" * 32
        + bytes([0])
        + struct.pack(">H", 2) + b"\x00\x2f"
        + bytes([1]) + b"\x00"
        + struct.pack(">H", ext_len)
        + struct.pack(">H", 0x0000) + struct.pack(">H", len(sni_ext_data)) + sni_ext_data
    )
    rec_len = 1 + 3 + len(hs_body)
    return (
        bytes([0x16, 0x03, 0x01])
        + struct.pack(">H", rec_len)
        + bytes([0x01])
        + struct.pack(">I", len(hs_body))[1:]
        + hs_body
    )

# DNS query (minimal)
def _make_dns_query():
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    return header + b"\x04test\x00" + struct.pack(">HH", 1, 1)

# NTP client packet (minimal)
def _make_ntp_request():
    return b"\x1b" + b"\x00" * 47


_listeners: list[socket.socket] = []
_stop = False


def _accept_loop(sock: socket.socket) -> None:
    while not _stop and sock.fileno() >= 0:
        try:
            sock.settimeout(0.5)
            conn, _ = sock.accept()
            try:
                conn.recv(4096)
            except Exception:
                pass
            conn.close()
        except socket.timeout:
            continue
        except OSError:
            break


def _start_listeners() -> None:
    global _listeners
    ports = [p for p, _ in TCP_PORTS_PAYLOADS] + [443]
    for port in ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((TARGET, port))
            s.listen(2)
            _listeners.append(s)
            t = threading.Thread(target=_accept_loop, args=(s,), daemon=True)
            t.start()
        except OSError as e:
            print(f"Warning: could not bind {TARGET}:{port} ({e}). Skip that port.", file=sys.stderr)
    print(f"Listening on {TARGET} ports: {ports}")


def _send_tcp(port: int, payload: bytes) -> None:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect((TARGET, port))
        s.sendall(payload)
        s.close()
    except Exception:
        pass


def _send_udp(port: int, payload: bytes) -> None:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(payload, (TARGET, port))
        s.close()
    except Exception:
        pass


def _one_burst() -> None:
    for port, payload in TCP_PORTS_PAYLOADS:
        _send_tcp(port, payload)
        time.sleep(0.05)
    _send_tcp(443, _make_tls_client_hello())
    _send_udp(53, _make_dns_query())
    _send_udp(123, _make_ntp_request())


def main() -> int:
    print("Metadata traffic simulator — sending to", TARGET)
    print("Run Edge collector with EDGE_CAPTURE_INTERFACE=lo to capture this traffic.")
    print("Press Ctrl+C to stop.\n")
    _start_listeners()
    time.sleep(0.3)
    count = 0
    try:
        while True:
            _one_burst()
            count += 1
            if count % 5 == 0:
                print(f"  Sent {count} bursts (RDP, SSH, SMB, LDAP, HTTP, HTTPS, MQTT, AMQP, DNS, NTP)")
            time.sleep(INTERVAL)
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        global _stop
        _stop = True
        for s in _listeners:
            try:
                s.close()
            except Exception:
                pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
