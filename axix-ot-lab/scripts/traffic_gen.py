#!/usr/bin/env python3
"""
OT/IT/IIoT traffic generator for the Axix OT digital-twin lab.

Originally a tiny Modbus poller that ran inside the Edge container so the
passive capture on ``eth0`` would see real Modbus to OpenPLC. That legacy
behaviour is preserved for backwards compatibility: running the script with
no arguments still loops FC1/FC3 reads against ``openplc:502`` (the Edge
Dockerfile depends on this).

When invoked with ``--mode <mode>`` the script supports a full catalogue of
OT, IT and IIoT test scenarios used to exercise the Edge parser, the rule
engine (``config/rules/modbus.yaml``, ``config/rules/dnp3.yaml``) and the
Core ingest pipeline. See ``--help`` for the full list.

Examples
--------
    python traffic_gen.py
        Legacy behaviour — FC1+FC3 reads to ``openplc:502`` every second.

    python traffic_gen.py --mode normal --duration 60 --target openplc \\
                          --intensity medium
        Steady baseline OT traffic for 60 seconds.

    python traffic_gen.py --mode modbus_scan --target 10.40.1.31 --verify
        T0846 reconnaissance burst, then poll Core for the resulting
        incident and print MTTD.

Source-IP spoofing
------------------
Several scenarios specify a *source IP* (e.g. unauthorised master at
``10.10.1.200`` or HMI impersonation at ``10.40.2.20``). True source-IP
control requires raw packet injection. The script will use ``scapy`` if
available **and** the process has the necessary capabilities
(``CAP_NET_RAW``, root, etc.); otherwise it falls back to a real TCP
connection from the host's primary IP and prints a notice that the source
IP is best-effort. The behavioural intent of the test (function code,
register, payload, timing) is always preserved.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import socket
import struct
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

# ---------------------------------------------------------------------------
# Optional dependencies. The script must remain importable / runnable even
# when these are missing; individual modes will degrade gracefully.
# ---------------------------------------------------------------------------
try:
    from pymodbus.client import ModbusTcpClient  # type: ignore
    HAS_PYMODBUS = True
except Exception:
    ModbusTcpClient = None  # type: ignore
    HAS_PYMODBUS = False

try:
    # scapy is heavy but already in requirements.txt; only used for raw
    # packet injection when a spoofed source IP is required.
    from scapy.all import IP, TCP, Raw, send as scapy_send, conf as scapy_conf  # type: ignore
    HAS_SCAPY = True
except Exception:
    HAS_SCAPY = False

try:
    import httpx  # type: ignore
    HAS_HTTPX = True
except Exception:
    HAS_HTTPX = False

try:
    import requests  # type: ignore
    HAS_REQUESTS = True
except Exception:
    HAS_REQUESTS = False

# Edge HMAC helpers (used for signed Core ingest). Imported lazily-tolerant:
# the script can still run all OT/IIoT modes when the ``edge`` package is
# not on sys.path (e.g. when invoked from a packaged deployment).
try:
    from edge.transport.models import build_batch_payload  # type: ignore
    from edge.transport.signing import (  # type: ignore
        canonical_batch_body_bytes,
        compute_hmac_sha256_hex,
        format_signature_header,
    )
    HAS_EDGE_HELPERS = True
except Exception:
    HAS_EDGE_HELPERS = False

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
LEGACY_PLC_HOST = "openplc"
MODBUS_PORT = 502
DNP3_PORT = 20000
OPCUA_PORT = 4840
SMB_PORT = 445
RDP_PORT = 3389

# Default target convention used by the lab (matches the prompt spec).
DEFAULT_TARGETS_BY_MODE: dict[str, str] = {
    "normal": "10.40.1.31,10.40.1.32",
    "modbus_scan": "10.40.1.31",
    "setpoint_write": "10.40.1.31",
    "replay_attack": "10.40.1.31",
    "dnp3_operate": "10.40.2.50",
    "false_data": "10.40.1.31",
    "it_lateral": "10.40.1.31",
    "kill_chain": "10.40.1.31",
}
HISTORIAN_IP = "10.40.3.11"
HMI_IP = "10.40.2.20"
UNAUTH_SRC_IP = "10.10.1.200"

# Intensity multipliers applied to baseline rates. Higher intensity ==
# faster cadence (shorter sleep between operations).
INTENSITY_RATE_MULT: dict[str, float] = {
    "low": 0.5,
    "medium": 1.0,
    "high": 3.0,
}


# ---------------------------------------------------------------------------
# Context / stats
# ---------------------------------------------------------------------------
@dataclass
class ModeContext:
    """Runtime configuration for a single traffic-generator invocation."""

    mode: str
    targets: list[str]
    duration: float
    intensity: str
    src_ip: str | None
    verify: bool
    core_base_url: str
    core_ingest_url: str
    core_tenant: str
    hmac_secret: str
    iface: str | None

    @property
    def rate_mult(self) -> float:
        return INTENSITY_RATE_MULT.get(self.intensity, 1.0)

    @property
    def primary_target(self) -> str:
        return self.targets[0] if self.targets else LEGACY_PLC_HOST


@dataclass
class StatsTracker:
    """Tracks events sent and prints periodic progress."""

    mode: str
    duration: float
    started_at: float = field(default_factory=time.monotonic)
    sent: int = 0
    last_print: float = 0.0

    def increment(self, n: int = 1) -> None:
        self.sent += n
        now = time.monotonic()
        if now - self.last_print >= 5.0:
            self.last_print = now
            elapsed = now - self.started_at
            print(
                f"  [Live] {self.mode}: events_sent={self.sent} "
                f"elapsed={elapsed:.1f}s",
                flush=True,
            )

    def finish(self) -> float:
        elapsed = time.monotonic() - self.started_at
        print(
            f"Complete. Sent: {self.sent} events in {elapsed:.1f}s",
            flush=True,
        )
        return elapsed


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------
def _resolve(host: str) -> str:
    """Best-effort hostname → IP. Returns the input unchanged on failure."""
    try:
        return socket.gethostbyname(host)
    except Exception:
        return host


def _sleep_remaining(deadline: float) -> bool:
    """Sleep until ``deadline`` (monotonic). Returns False if already past."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return False
    time.sleep(remaining)
    return True


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _http_post_json(url: str, body_bytes: bytes, headers: dict[str, str], timeout: float = 5.0) -> tuple[int, str]:
    """
    Generic JSON POST. Prefers httpx, falls back to requests, then urllib.
    Returns (status_code, response_text).
    """
    if HAS_HTTPX:
        try:
            r = httpx.post(url, content=body_bytes, headers=headers, timeout=timeout)
            return r.status_code, r.text
        except Exception as exc:
            return 0, f"httpx error: {exc}"
    if HAS_REQUESTS:
        try:
            r = requests.post(url, data=body_bytes, headers=headers, timeout=timeout)
            return r.status_code, r.text
        except Exception as exc:
            return 0, f"requests error: {exc}"
    # urllib fallback
    try:
        from urllib import request as _ur

        req = _ur.Request(url, data=body_bytes, headers=headers, method="POST")
        with _ur.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (controlled URL)
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except Exception as exc:
        return 0, f"urllib error: {exc}"


def _http_get_json(url: str, params: dict[str, str] | None = None, timeout: float = 5.0) -> tuple[int, Any]:
    """Generic JSON GET. Returns (status, parsed_json_or_text)."""
    if HAS_HTTPX:
        try:
            r = httpx.get(url, params=params, timeout=timeout)
            try:
                return r.status_code, r.json()
            except Exception:
                return r.status_code, r.text
        except Exception as exc:
            return 0, f"httpx error: {exc}"
    if HAS_REQUESTS:
        try:
            r = requests.get(url, params=params, timeout=timeout)
            try:
                return r.status_code, r.json()
            except Exception:
                return r.status_code, r.text
        except Exception as exc:
            return 0, f"requests error: {exc}"
    try:
        from urllib import parse as _up
        from urllib import request as _ur

        full = url
        if params:
            sep = "&" if "?" in url else "?"
            full = f"{url}{sep}{_up.urlencode(params)}"
        with _ur.urlopen(full, timeout=timeout) as resp:  # noqa: S310
            text = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(text)
            except Exception:
                return resp.status, text
    except Exception as exc:
        return 0, f"urllib error: {exc}"


# ---------------------------------------------------------------------------
# Raw packet injection (for spoofed source IP)
# ---------------------------------------------------------------------------
def _scapy_inject(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
    iface: str | None = None,
) -> bool:
    """
    Inject a single PSH+ACK TCP segment with the given payload onto the wire.

    No real handshake is performed; the goal is for the Edge passive capture
    to see the L4 payload, which is sufficient for the in-line parsers
    (Modbus / DNP3) to fire. Returns True on success.
    """
    if not HAS_SCAPY:
        return False
    try:
        if iface:
            scapy_conf.iface = iface  # type: ignore[attr-defined]
        pkt = (
            IP(src=src_ip, dst=dst_ip)
            / TCP(
                sport=src_port,
                dport=dst_port,
                flags="PA",
                seq=random.randint(1000, 1_000_000),
                ack=random.randint(1, 1_000_000),
                window=8192,
            )
            / Raw(load=payload)
        )
        scapy_send(pkt, iface=iface, verbose=False)
        return True
    except Exception as exc:
        print(f"  scapy inject failed ({exc!r}); falling back to socket.connect()", flush=True)
        return False


def _socket_connect_send(dst_ip: str, dst_port: int, payload: bytes, timeout: float = 1.5) -> bool:
    """
    Real TCP connect + send. Uses the host's primary IP — the requested
    ``src_ip`` cannot be honoured in this fallback path.
    """
    try:
        with socket.create_connection((dst_ip, dst_port), timeout=timeout) as s:
            s.sendall(payload)
        return True
    except Exception:
        return False


def _send_with_optional_spoof(
    ctx: ModeContext,
    dst_ip: str,
    dst_port: int,
    payload: bytes,
    src_port: int | None = None,
) -> bool:
    """
    Deliver ``payload`` to ``dst_ip:dst_port``. If ``ctx.src_ip`` is set and
    raw injection is available, spoof the source IP; otherwise fall back to
    a normal TCP connection.
    """
    sport = src_port if src_port is not None else random.randint(40000, 60000)
    if ctx.src_ip:
        if _scapy_inject(ctx.src_ip, dst_ip, sport, dst_port, payload, iface=ctx.iface):
            return True
    return _socket_connect_send(dst_ip, dst_port, payload)


# ---------------------------------------------------------------------------
# Modbus payload helpers (used both for protocol-correct pymodbus traffic
# and for raw scapy injection where source-IP control is required).
# ---------------------------------------------------------------------------
def _modbus_tcp_request(fc: int, address: int, count_or_value: int, *, tid: int = 1, unit: int = 1) -> bytes:
    """Build a Modbus/TCP request PDU+MBAP for read/single-write FCs."""
    pdu = struct.pack(">BHH", fc, address, count_or_value)
    mbap = struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit)
    return mbap + pdu


def _modbus_tcp_write_multiple(address: int, values: list[int], *, tid: int = 1, unit: int = 1) -> bytes:
    """Build a Modbus/TCP FC16 (Write Multiple Registers) frame."""
    qty = len(values)
    byte_count = qty * 2
    pdu = struct.pack(">BHHB", 0x10, address, qty, byte_count) + b"".join(
        struct.pack(">H", v & 0xFFFF) for v in values
    )
    mbap = struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit)
    return mbap + pdu


# ---------------------------------------------------------------------------
# DNP3 payload helpers
# ---------------------------------------------------------------------------
def _dnp3_direct_operate_frame(point: int, control_code: int) -> bytes:
    """
    Build a minimal DNP3 frame that the Edge DNP3 parser will recognise as a
    Direct Operate (FC 0x81) on group 12 / variation 1 at ``point``.

    The frame is intentionally simplified: real CRCs are not computed (the
    Edge parser does not validate them). Source / destination address bytes
    are deliberately set out of the parser's object-group scan range
    (``> 60``) so the first valid (group, variation) pair found in the
    payload is the one we encode at byte offset 13.
    """
    start = b"\x05\x64"
    length = b"\x14"
    ctrl = b"\xC4"
    dest = struct.pack("<H", 200)         # 0xC8 0x00 — out of group scan range
    src = struct.pack("<H", 200)
    crc1 = b"\xAA\xBB"                    # filler — parser ignores
    transport = b"\xC0"
    app_ctrl = b"\xC0"
    fc = b"\x81"                          # Direct Operate (per spec / parser)
    obj_header = bytes([0x0C, 0x01])      # group 12, variation 1
    qualifier = bytes([0x17, 0x01])       # 8-bit count + 8-bit indices, count=1
    index = bytes([point & 0xFF])
    crob = bytes([control_code & 0xFF, 0x01]) + b"\x00" * 8 + b"\x00"
    return (
        start + length + ctrl + dest + src + crc1
        + transport + app_ctrl + fc
        + obj_header + qualifier + index + crob
    )


# ---------------------------------------------------------------------------
# OPC-UA helpers — minimal HEL message just to give the Edge OPC-UA parser
# something to chew on. We aren't speaking the full handshake.
# ---------------------------------------------------------------------------
def _opcua_hel(endpoint_url: str = "opc.tcp://historian:4840") -> bytes:
    url = endpoint_url.encode("utf-8")
    body = (
        struct.pack("<I", 0)              # protocol version
        + struct.pack("<I", 65535)        # receive buffer size
        + struct.pack("<I", 65535)        # send buffer size
        + struct.pack("<I", 1048576)      # max message size
        + struct.pack("<I", 0)            # max chunk count
        + struct.pack("<I", len(url)) + url
    )
    msg_len = 8 + len(body)
    return b"HELF" + struct.pack("<I", msg_len) + body


def _opcua_browse(target: str, ctx: ModeContext) -> bool:
    """
    Lightweight OPC-UA "browse" stand-in: open a TCP connection to 4840 and
    send a HEL message. The Edge OPC-UA parser keys off the message header,
    not the full session, so this is sufficient to register an event.
    """
    payload = _opcua_hel(f"opc.tcp://{target}:{OPCUA_PORT}")
    return _send_with_optional_spoof(ctx, _resolve(target), OPCUA_PORT, payload)


# ---------------------------------------------------------------------------
# Core ingest helpers (used by it_lateral and kill_chain IT events)
# ---------------------------------------------------------------------------
def _canonical_body(payload: dict[str, Any]) -> bytes:
    """Deterministic JSON encoding (matches Edge canonical signing form)."""
    if HAS_EDGE_HELPERS:
        return canonical_batch_body_bytes(payload)
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _hmac_hex(secret: bytes, ts: int, body: bytes) -> str:
    if HAS_EDGE_HELPERS:
        return compute_hmac_sha256_hex(secret, ts, body)
    import hashlib
    import hmac

    msg = f"{ts}\n".encode("utf-8") + body
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def _format_sig(hex_digest: str) -> str:
    if HAS_EDGE_HELPERS:
        return format_signature_header(hex_digest)
    return f"sha256={hex_digest}"


def _build_batch(events: list[dict[str, Any]]) -> dict[str, Any]:
    if HAS_EDGE_HELPERS:
        import uuid

        return build_batch_payload(
            events,
            tenant_id=os.environ.get("EDGE_TENANT_ID") or os.environ.get("TENANT_ID", "tenant-demo"),
            edge_id=os.environ.get("EDGE_TRANSPORT_EDGE_ID", "").strip() or str(uuid.uuid4()),
            batch_seq=int(os.environ.get("EDGE_TRAFFIC_GEN_BATCH_SEQ", "0")),
        )
    return {
        "batch_sent_at": _now_iso(),
        "count": len(events),
        "events": events,
    }


def _post_core_events(ctx: ModeContext, events: list[dict[str, Any]]) -> bool:
    """Sign + POST a batch of events directly to the Core ingest endpoint."""
    if not events:
        return True
    body = _build_batch(events)
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "X-Tenant-ID": ctx.core_tenant,
    }
    if ctx.hmac_secret:
        ts = int(time.time())
        inner_bytes = _canonical_body(body)
        sig = _hmac_hex(ctx.hmac_secret.encode("utf-8"), ts, inner_bytes)
        body = {**body, "hmac": sig}
        body_bytes = _canonical_body(body)
        headers["X-Timestamp"] = str(ts)
        headers["X-HMAC-SHA256"] = sig.lower()
    else:
        body_bytes = _canonical_body(body)
    status, text = _http_post_json(ctx.core_ingest_url, body_bytes, headers, timeout=5.0)
    if status in (200, 202):
        return True
    print(
        f"  Core ingest POST failed url={ctx.core_ingest_url} status={status} "
        f"body={(text or '')[:160]!r}",
        flush=True,
    )
    return False


def _it_event(
    *,
    event_type: str,
    src_ip: str,
    dst_ip: str,
    dst_port: int,
    src_port: int | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a synthetic IT-layer event payload for the Core ingest API."""
    payload: dict[str, Any] = {
        "timestamp": _now_iso(),
        "src_ip": src_ip,
        "src_port": src_port if src_port is not None else random.randint(40000, 60000),
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": "IT",
        "message_type": event_type,
        "action_type": "IT_EVENT",
    }
    if extra:
        payload.update(extra)
    return payload


# ---------------------------------------------------------------------------
# Modes
# ---------------------------------------------------------------------------
def _print_header(ctx: ModeContext) -> None:
    print(f"Starting {ctx.mode} at {ctx.intensity} intensity", flush=True)
    print(f"Target: {','.join(ctx.targets) if ctx.targets else '-'}", flush=True)
    print(f"Duration: {ctx.duration:.0f}s", flush=True)


def _open_modbus_clients(targets: list[str]) -> list[Any]:
    if not HAS_PYMODBUS:
        return []
    clients = []
    for t in targets:
        try:
            c = ModbusTcpClient(t, port=MODBUS_PORT)
            clients.append((t, c))
        except Exception as exc:
            print(f"  pymodbus client init failed for {t}: {exc!r}", flush=True)
    return clients


def _close_modbus_clients(clients: list[Any]) -> None:
    for _, c in clients:
        try:
            c.close()
        except Exception:
            pass


def mode_normal(ctx: ModeContext) -> StatsTracker:
    """
    Steady baseline OT traffic.

    * Modbus FC3 reads to each PLC target every 0.5 s (scaled by intensity)
    * OPC-UA browse to the historian every 10 s

    Purpose: establish behavioural baseline in the Edge.
    """
    stats = StatsTracker(ctx.mode, ctx.duration)
    end_at = stats.started_at + ctx.duration
    modbus_interval = max(0.05, 0.5 / ctx.rate_mult)
    opcua_interval = max(1.0, 10.0 / ctx.rate_mult)
    next_opcua = stats.started_at + opcua_interval

    clients = _open_modbus_clients(ctx.targets)

    try:
        next_modbus = stats.started_at
        while time.monotonic() < end_at:
            now = time.monotonic()
            if now >= next_modbus:
                if HAS_PYMODBUS and clients:
                    for host, c in clients:
                        try:
                            c.connect()
                            c.read_holding_registers(0, count=10, device_id=1)
                            stats.increment()
                        except Exception:
                            pass
                else:
                    payload = _modbus_tcp_request(0x03, 0, 10)
                    for host in ctx.targets:
                        if _send_with_optional_spoof(ctx, _resolve(host), MODBUS_PORT, payload):
                            stats.increment()
                next_modbus = now + modbus_interval

            if now >= next_opcua:
                if _opcua_browse(HISTORIAN_IP, ctx):
                    stats.increment()
                next_opcua = now + opcua_interval

            time.sleep(min(modbus_interval, max(0.05, next_opcua - time.monotonic())))
    finally:
        _close_modbus_clients(clients)

    stats.finish()
    return stats


def mode_modbus_scan(ctx: ModeContext) -> StatsTracker:
    """T0846 reconnaissance: 254 FC1 reads + 254 FC2 reads in ~3 s."""
    stats = StatsTracker(ctx.mode, ctx.duration)
    target_ip = _resolve(ctx.primary_target)
    target_count = 254
    burst_window = 3.0
    per_request = burst_window / (target_count * 2)

    src_ip = ctx.src_ip or UNAUTH_SRC_IP
    print(f"  Source: {src_ip} (spoofed: {bool(HAS_SCAPY and ctx.src_ip)})", flush=True)

    spoof_ctx = ModeContext(**{**ctx.__dict__, "src_ip": src_ip})

    for fc, label in ((0x01, "FC1 read coils"), (0x02, "FC2 read discrete inputs")):
        for addr in range(target_count):
            payload = _modbus_tcp_request(fc, addr, 1, tid=(addr + 1) & 0xFFFF)
            if _send_with_optional_spoof(spoof_ctx, target_ip, MODBUS_PORT, payload):
                stats.increment()
            time.sleep(per_request)
        print(f"  Burst complete: {label} x{target_count}", flush=True)

    stats.finish()
    return stats


def mode_setpoint_write(ctx: ModeContext) -> StatsTracker:
    """T0831 unauthorised control: FC16 + FC6 writes from unauthorised src."""
    stats = StatsTracker(ctx.mode, ctx.duration)
    target_ip = _resolve(ctx.primary_target)
    src_ip = ctx.src_ip or UNAUTH_SRC_IP
    print(f"  Source: {src_ip} (spoofed: {bool(HAS_SCAPY and ctx.src_ip)})", flush=True)

    spoof_ctx = ModeContext(**{**ctx.__dict__, "src_ip": src_ip})

    fc16 = _modbus_tcp_write_multiple(0, [9999], tid=0xA001)
    if _send_with_optional_spoof(spoof_ctx, target_ip, MODBUS_PORT, fc16):
        stats.increment()
    print("  Sent FC16 Write Multiple Registers @ 40001 = 9999 (out-of-range)", flush=True)

    time.sleep(0.5)

    fc6 = _modbus_tcp_request(0x06, 9, 255, tid=0xA002)
    if _send_with_optional_spoof(spoof_ctx, target_ip, MODBUS_PORT, fc6):
        stats.increment()
    print("  Sent FC6 Single Register Write @ 40010 = 255", flush=True)

    deadline = stats.started_at + ctx.duration
    while time.monotonic() < deadline:
        time.sleep(0.5)
        stats.increment(0)

    stats.finish()
    return stats


def mode_replay_attack(ctx: ModeContext) -> StatsTracker:
    """
    T0830 AitM replay simulation.

    * Capture 10 normal FC3 requests at 1/s (legitimate cadence).
    * Wait the replay delay (5 minutes per spec, scaled to fit ``duration``
      when shorter so the whole demo terminates).
    * Burst-replay all 10 captured frames in <1 s with identical payload.
    """
    stats = StatsTracker(ctx.mode, ctx.duration)
    target_ip = _resolve(ctx.primary_target)
    capture_count = 10
    capture_interval = 1.0
    capture_duration = capture_count * capture_interval
    spec_replay_delay = 300.0
    # Shrink the replay delay if duration is shorter than spec — keep at
    # least 5 s gap so the timing-anomaly signature is still distinguishable.
    available = max(0.0, ctx.duration - capture_duration - 1.0)
    replay_delay = min(spec_replay_delay, max(5.0, available))

    captured: list[bytes] = []
    print(f"  Capturing {capture_count} legitimate FC3 reads at 1/s ...", flush=True)
    for i in range(capture_count):
        payload = _modbus_tcp_request(0x03, 0, 5, tid=(i + 1) & 0xFFFF)
        captured.append(payload)
        if _send_with_optional_spoof(ctx, target_ip, MODBUS_PORT, payload):
            stats.increment()
        time.sleep(capture_interval)

    print(f"  Waiting {replay_delay:.0f}s before replay burst ...", flush=True)
    wait_end = time.monotonic() + replay_delay
    while time.monotonic() < wait_end:
        time.sleep(min(5.0, wait_end - time.monotonic()))
        stats.increment(0)  # heartbeat for [Live] line

    print("  Replaying captured frames as <1s burst (timing anomaly)", flush=True)
    burst_per = 0.05  # 10 frames * 0.05 = 0.5 s, well under 1 s
    for payload in captured:
        if _send_with_optional_spoof(ctx, target_ip, MODBUS_PORT, payload):
            stats.increment()
        time.sleep(burst_per)

    stats.finish()
    return stats


def mode_dnp3_operate(ctx: ModeContext) -> StatsTracker:
    """DNP3 Direct Operate command injection from an unauthorised master."""
    stats = StatsTracker(ctx.mode, ctx.duration)
    target_ip = _resolve(ctx.primary_target)
    src_ip = ctx.src_ip or UNAUTH_SRC_IP
    print(f"  Source: {src_ip} (spoofed: {bool(HAS_SCAPY and ctx.src_ip)})", flush=True)

    spoof_ctx = ModeContext(**{**ctx.__dict__, "src_ip": src_ip})
    LATCH_ON = 0x03

    frame = _dnp3_direct_operate_frame(point=5, control_code=LATCH_ON)
    if _send_with_optional_spoof(spoof_ctx, target_ip, DNP3_PORT, frame):
        stats.increment()
    print(
        f"  Sent DNP3 FC=0x81 (Direct Operate) g12v1 point=5 control=LATCH_ON "
        f"to {target_ip}:{DNP3_PORT}",
        flush=True,
    )

    deadline = stats.started_at + ctx.duration
    while time.monotonic() < deadline:
        time.sleep(0.5)
        stats.increment(0)

    stats.finish()
    return stats


def mode_false_data(ctx: ModeContext) -> StatsTracker:
    """
    T0832 false-data injection.

    Sends benign-looking FC3 reads to the PLC (legitimate cadence), but
    interleaves FC6 single-register writes whose source IP is spoofed to
    the legitimate HMI (10.40.2.20) — which in baseline only ever reads.
    """
    stats = StatsTracker(ctx.mode, ctx.duration)
    target_ip = _resolve(ctx.primary_target)
    spoofed_hmi = ctx.src_ip or HMI_IP
    print(f"  Spoofed HMI src: {spoofed_hmi} (spoofed: {bool(HAS_SCAPY)})", flush=True)

    spoof_ctx = ModeContext(**{**ctx.__dict__, "src_ip": spoofed_hmi})

    end_at = stats.started_at + ctx.duration
    write_every = max(2.0, 5.0 / ctx.rate_mult)
    next_write = stats.started_at + write_every
    next_read = stats.started_at

    while time.monotonic() < end_at:
        now = time.monotonic()
        if now >= next_read:
            payload = _modbus_tcp_request(0x03, 0, 10)
            if _send_with_optional_spoof(ctx, target_ip, MODBUS_PORT, payload):
                stats.increment()
            next_read = now + max(0.25, 1.0 / ctx.rate_mult)
        if now >= next_write:
            write_payload = _modbus_tcp_request(0x06, 9, random.randint(1, 100))
            if _send_with_optional_spoof(spoof_ctx, target_ip, MODBUS_PORT, write_payload):
                stats.increment()
            next_write = now + write_every
        time.sleep(0.1)

    stats.finish()
    return stats


def mode_it_lateral(ctx: ModeContext) -> StatsTracker:
    """
    IT lateral movement (events go DIRECTLY to Core ingest API).

    Spec timing is T+0s / T+30s / T+60s. If ``--duration`` is shorter than
    the natural 60 s timeline, gaps are scaled down proportionally so the
    run still finishes — but the relative ordering and ratios are kept.
    """
    stats = StatsTracker(ctx.mode, ctx.duration)
    print(f"  Posting IT events to Core ingest: {ctx.core_ingest_url}", flush=True)

    plc_ip = _resolve(ctx.primary_target)

    natural_total = 60.0
    scale = 1.0 if ctx.duration >= natural_total else max(0.05, ctx.duration / natural_total)
    gap1 = 30.0 * scale
    gap2 = 30.0 * scale

    e1 = _it_event(
        event_type="WIN_EVENT_4624",
        src_ip="10.40.0.10",
        dst_ip=HISTORIAN_IP,
        dst_port=RDP_PORT,
        extra={"event_id": 4624, "logon_type": 10, "user": "svc_historian"},
    )
    if _post_core_events(ctx, [e1]):
        stats.increment()
    print("  T+0s   WinEvent 4624 (login on historian) -> Core", flush=True)

    time.sleep(gap1)
    e2 = _it_event(
        event_type="SMB_CONNECT",
        src_ip=HISTORIAN_IP,
        dst_ip=plc_ip,
        dst_port=SMB_PORT,
        extra={"share": "ADMIN$"},
    )
    if _post_core_events(ctx, [e2]):
        stats.increment()
    print(f"  T+{gap1:.0f}s  SMB connection historian -> PLC subnet -> Core", flush=True)

    time.sleep(gap2)
    e3 = _it_event(
        event_type="MODBUS_SCAN",
        src_ip=HISTORIAN_IP,
        dst_ip=plc_ip,
        dst_port=MODBUS_PORT,
        extra={"function_codes": [1, 2, 3, 4], "addresses_probed": 254},
    )
    if _post_core_events(ctx, [e3]):
        stats.increment()
    print(f"  T+{gap1 + gap2:.0f}s  Modbus scan from historian IP -> Core", flush=True)

    stats.finish()
    return stats


def mode_kill_chain(ctx: ModeContext) -> StatsTracker:
    """Full 7-event ICS kill chain on a fixed timeline."""
    stats = StatsTracker(ctx.mode, max(ctx.duration, 35.0))
    plc_ip = _resolve(ctx.primary_target)

    schedule: list[tuple[float, str, Callable[[], bool]]] = [
        (
            0.0,
            "T+0s   IT phishing event (-> Core)",
            lambda: _post_core_events(
                ctx,
                [
                    _it_event(
                        event_type="EMAIL_PHISHING",
                        src_ip="203.0.113.42",
                        dst_ip="10.40.0.20",
                        dst_port=25,
                        extra={"sender": "vendor@evil.example", "user": "alice"},
                    )
                ],
            ),
        ),
        (
            5.0,
            "T+5s   Credential dump (-> Core)",
            lambda: _post_core_events(
                ctx,
                [
                    _it_event(
                        event_type="CREDENTIAL_DUMP",
                        src_ip="10.40.0.20",
                        dst_ip="10.40.0.20",
                        dst_port=0,
                        extra={"tool": "mimikatz", "process": "lsass.exe"},
                    )
                ],
            ),
        ),
        (
            10.0,
            "T+10s  RDP lateral movement (-> Core)",
            lambda: _post_core_events(
                ctx,
                [
                    _it_event(
                        event_type="RDP_LOGON",
                        src_ip="10.40.0.20",
                        dst_ip=HISTORIAN_IP,
                        dst_port=RDP_PORT,
                        extra={"user": "alice", "result": "success"},
                    )
                ],
            ),
        ),
        (
            15.0,
            "T+15s  Privileged historian login (-> Core)",
            lambda: _post_core_events(
                ctx,
                [
                    _it_event(
                        event_type="WIN_EVENT_4672",
                        src_ip=HISTORIAN_IP,
                        dst_ip=HISTORIAN_IP,
                        dst_port=0,
                        extra={"event_id": 4672, "user": "alice", "privileges": ["SeDebugPrivilege"]},
                    )
                ],
            ),
        ),
        (
            20.0,
            "T+20s  Modbus scan from historian IP (-> Edge parser)",
            lambda: _kill_chain_modbus_scan(ctx, plc_ip, src_ip=HISTORIAN_IP, count=64),
        ),
        (
            25.0,
            "T+25s  Setpoint write (-> Edge parser)",
            lambda: _kill_chain_modbus_write(ctx, plc_ip, src_ip=HISTORIAN_IP, address=0, value=9999, fc=0x10),
        ),
        (
            30.0,
            "T+30s  Safety relay write attempt (-> Edge parser)",
            lambda: _kill_chain_modbus_write(ctx, plc_ip, src_ip=HISTORIAN_IP, address=49, value=1, fc=0x05),
        ),
    ]

    for offset, label, action in schedule:
        target_t = stats.started_at + offset
        delay = target_t - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        ok = False
        try:
            ok = bool(action())
        except Exception as exc:
            print(f"  step error: {exc!r}", flush=True)
        if ok:
            stats.increment()
        print(f"  {label} sent={ok}", flush=True)

    stats.finish()
    return stats


def _kill_chain_modbus_scan(ctx: ModeContext, target_ip: str, *, src_ip: str, count: int) -> bool:
    spoof_ctx = ModeContext(**{**ctx.__dict__, "src_ip": src_ip})
    sent = 0
    for addr in range(count):
        payload = _modbus_tcp_request(0x01, addr, 1, tid=(addr + 1) & 0xFFFF)
        if _send_with_optional_spoof(spoof_ctx, target_ip, MODBUS_PORT, payload):
            sent += 1
        time.sleep(0.005)
    return sent > 0


def _kill_chain_modbus_write(
    ctx: ModeContext, target_ip: str, *, src_ip: str, address: int, value: int, fc: int
) -> bool:
    spoof_ctx = ModeContext(**{**ctx.__dict__, "src_ip": src_ip})
    if fc == 0x10:
        payload = _modbus_tcp_write_multiple(address, [value])
    else:
        payload = _modbus_tcp_request(fc, address, value)
    return _send_with_optional_spoof(spoof_ctx, target_ip, MODBUS_PORT, payload)


# ---------------------------------------------------------------------------
# --verify: poll Core for incidents related to this run
# ---------------------------------------------------------------------------
def _expected_incident_keywords(mode: str) -> list[str]:
    return {
        "modbus_scan": ["scan", "T0846", "modbus", "recon"],
        "setpoint_write": ["WRITE", "T0831", "setpoint", "control"],
        "replay_attack": ["replay", "T0830", "anomaly"],
        "dnp3_operate": ["DNP3", "OPERATE", "T0855", "control"],
        "false_data": ["T0832", "WRITE", "anomaly", "false"],
        "it_lateral": ["lateral", "T0859", "SMB", "RDP"],
        "kill_chain": ["kill_chain", "T0846", "T0831", "T0830", "lateral"],
        "normal": [],
    }.get(mode, [])


def _poll_core_incidents(ctx: ModeContext, since_ts: float) -> list[dict[str, Any]]:
    candidates = [
        f"{ctx.core_base_url.rstrip('/')}/v1/incidents",
        f"{ctx.core_base_url.rstrip('/')}/incidents",
        f"{ctx.core_base_url.rstrip('/')}/api/v1/incidents",
    ]
    for url in candidates:
        status, data = _http_get_json(url, params={"tenant_id": ctx.core_tenant}, timeout=5.0)
        if status != 200:
            continue
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            items = data.get("items") or data.get("incidents") or data.get("data") or []
        else:
            continue
        if not isinstance(items, list):
            continue
        recent: list[dict[str, Any]] = []
        for inc in items:
            if not isinstance(inc, dict):
                continue
            ts_field = inc.get("created_at") or inc.get("timestamp") or inc.get("first_seen")
            inc_ts = _parse_iso_to_epoch(ts_field) if ts_field else None
            if inc_ts is None or inc_ts >= since_ts - 5.0:
                recent.append(inc)
        return recent
    return []


def _parse_iso_to_epoch(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        s = str(value)
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return None


def verify_run(ctx: ModeContext, stats: StatsTracker) -> None:
    """Poll Core for incidents related to ``mode`` and print MTTD."""
    print()
    print(f"--verify: polling {ctx.core_base_url} for incidents ...", flush=True)
    keywords = _expected_incident_keywords(ctx.mode)
    deadline = time.time() + 30.0
    started_epoch = time.time() - (time.monotonic() - stats.started_at)
    matched: list[dict[str, Any]] = []

    while time.time() < deadline:
        recent = _poll_core_incidents(ctx, started_epoch)
        if recent:
            if not keywords:
                matched = recent
                break
            blob_matches = [
                inc for inc in recent
                if any(k.lower() in json.dumps(inc, default=str).lower() for k in keywords)
            ]
            if blob_matches:
                matched = blob_matches
                break
        time.sleep(2.0)

    print(f"Sent {stats.sent} events", flush=True)
    if not matched:
        print("Core detected: 0 matching incidents within 30s", flush=True)
        return

    severities = sorted({str(i.get("severity", "?")) for i in matched})
    rule_ids = sorted({str(i.get("rule_id", i.get("correlation_key", "?"))) for i in matched})
    first_ts = min(
        (
            _parse_iso_to_epoch(i.get("created_at") or i.get("timestamp") or i.get("first_seen"))
            or float("inf")
            for i in matched
        ),
        default=float("inf"),
    )
    print(
        f"Core detected: {len(matched)} incident(s) "
        f"({','.join(severities)}, {','.join(rule_ids)})",
        flush=True,
    )
    if first_ts != float("inf"):
        mttd = max(0.0, first_ts - started_epoch)
        print(f"MTTD: {mttd:.1f}s", flush=True)


# ---------------------------------------------------------------------------
# Legacy mode (no args): preserve original Dockerfile behaviour
# ---------------------------------------------------------------------------
def _legacy_loop() -> None:
    """Original FC1+FC3 poll loop against ``openplc:502``. Never returns."""
    if not HAS_PYMODBUS:
        print("pymodbus not installed; traffic generator skipped", file=sys.stderr)
        return
    client = ModbusTcpClient(LEGACY_PLC_HOST, port=MODBUS_PORT)
    while True:
        try:
            client.connect()
            client.read_coils(0, count=10, device_id=1)
            client.read_holding_registers(0, count=5, device_id=1)
            client.close()
        except Exception:
            pass
        time.sleep(1)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
MODE_DISPATCH: dict[str, Callable[[ModeContext], StatsTracker]] = {
    "normal": mode_normal,
    "modbus_scan": mode_modbus_scan,
    "setpoint_write": mode_setpoint_write,
    "replay_attack": mode_replay_attack,
    "dnp3_operate": mode_dnp3_operate,
    "false_data": mode_false_data,
    "it_lateral": mode_it_lateral,
    "kill_chain": mode_kill_chain,
}


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="traffic_gen",
        description="OT/IT/IIoT traffic generator for the Axix lab.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument(
        "--mode",
        choices=sorted(MODE_DISPATCH.keys()),
        help="Scenario to run. Omit for legacy FC1+FC3 polling loop.",
    )
    p.add_argument(
        "--duration",
        type=float,
        default=60.0,
        help="Total scenario duration in seconds.",
    )
    p.add_argument(
        "--target",
        type=str,
        default=None,
        help="Comma-separated target IPs/hostnames. Defaults per mode.",
    )
    p.add_argument(
        "--intensity",
        choices=["low", "medium", "high"],
        default="medium",
        help="Cadence multiplier for rate-based modes.",
    )
    p.add_argument(
        "--src-ip",
        type=str,
        default=None,
        help="Optional source IP for spoofing scenarios (requires scapy + CAP_NET_RAW).",
    )
    p.add_argument(
        "--iface",
        type=str,
        default=os.environ.get("EDGE_CAPTURE_INTERFACE"),
        help="Interface for raw scapy injection. Default: $EDGE_CAPTURE_INTERFACE or scapy auto.",
    )
    p.add_argument(
        "--verify",
        action="store_true",
        help="After sending, poll Core API and print detected incidents + MTTD.",
    )
    p.add_argument(
        "--core-base-url",
        type=str,
        default=os.environ.get("CORE_BASE_URL", "http://localhost:18100"),
        help="Core API base URL (used for --verify and IT/kill_chain ingest).",
    )
    p.add_argument(
        "--core-ingest-url",
        type=str,
        default=os.environ.get("EDGE_INGEST_URL", "http://localhost:18088/edge/ingest"),
        help="Core ingest endpoint for IT/kill_chain direct events.",
    )
    p.add_argument(
        "--core-tenant",
        type=str,
        default=os.environ.get("TENANT_ID", "tenant-demo"),
        help="X-Tenant-Id used when posting to Core.",
    )
    p.add_argument(
        "--hmac-secret",
        type=str,
        default=os.environ.get("EDGE_TRANSPORT_HMAC_SECRET", ""),
        help="HMAC secret for signed Core ingest. Defaults to env var.",
    )
    return p


def _resolve_targets(mode: str, raw: str | None) -> list[str]:
    if raw:
        return [t.strip() for t in raw.split(",") if t.strip()]
    default = DEFAULT_TARGETS_BY_MODE.get(mode, LEGACY_PLC_HOST)
    return [t.strip() for t in default.split(",") if t.strip()]


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)

    if args.mode is None:
        _legacy_loop()
        return 0

    ctx = ModeContext(
        mode=args.mode,
        targets=_resolve_targets(args.mode, args.target),
        duration=max(0.0, float(args.duration)),
        intensity=args.intensity,
        src_ip=args.src_ip,
        verify=bool(args.verify),
        core_base_url=args.core_base_url,
        core_ingest_url=args.core_ingest_url,
        core_tenant=args.core_tenant,
        hmac_secret=args.hmac_secret,
        iface=args.iface,
    )

    if args.mode in ("it_lateral", "kill_chain") and not ctx.hmac_secret:
        print(
            "  warning: EDGE_TRANSPORT_HMAC_SECRET not set; Core ingest will likely "
            "reject batches with `missing_signature_headers`.",
            flush=True,
        )

    if not HAS_SCAPY and ctx.src_ip:
        print(
            "  notice: scapy unavailable -- spoofed --src-ip cannot be honoured; "
            "TCP connections will originate from this host's primary IP.",
            flush=True,
        )

    _print_header(ctx)
    handler = MODE_DISPATCH[args.mode]
    try:
        stats = handler(ctx)
    except KeyboardInterrupt:
        print("Interrupted.", flush=True)
        return 130

    if ctx.verify:
        verify_run(ctx, stats)

    return 0


if __name__ == "__main__":
    sys.exit(main())
