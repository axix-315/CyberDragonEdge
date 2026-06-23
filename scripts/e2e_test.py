#!/usr/bin/env python3
"""
Phase 3 OT lab → Edge → Core smoke test.

Prefers generating Modbus traffic from the ``axix_edge`` container so passive
capture sees frames on the Docker bridge. Falls back to host → localhost:PLC_PORT.
"""
from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

EDGE_ROOT = Path(__file__).resolve().parent.parent
OT_COMPOSE = EDGE_ROOT / "axix-ot-lab" / "docker-compose.yml"

PLC_HOST = os.environ.get("E2E_PLC_HOST", "127.0.0.1")
PLC_PORT = int(os.environ.get("E2E_PLC_PORT", "5020"))
EDGE_HEALTH_URL = os.environ.get("EDGE_API_HEALTH", "http://localhost:8001/api/health")
CORE_INGEST_HEALTH = os.environ.get("CORE_INGEST_HEALTH", "http://localhost:18088/health")
CORE_PUBLIC = os.environ.get("CORE_PUBLIC_API", "http://localhost:18100")
CORE_AUTH = os.environ.get("CORE_AUTH_URL", "http://localhost:18105/auth/login")
TENANT = os.environ.get("TENANT_ID", "tenant-demo")
AUTH_USER = os.environ.get("E2E_AUTH_USERNAME", "analyst")
AUTH_PASS = os.environ.get("E2E_AUTH_PASSWORD", "StrongPass123!")
CORE_COMPOSE = Path(
    os.environ.get("CORE_COMPOSE_FILE", "/home/axtech/Documents/CyberDragonCore1.0/docker-compose.yml")
)

_MODBUS_SENDER_SCRIPT = r"""
import socket, struct
def frame(tid, fc, addr, qty):
    pdu = struct.pack(">BHH", fc, addr, qty)
    mbap = struct.pack(">HHHB", tid & 0xFFFF, 0, len(pdu) + 1, 1)
    return mbap + pdu
for i in range(10):
    s = socket.create_connection(("openplc", 502), timeout=5)
    s.sendall(frame(i + 1, 3, 0, 5))
    s.close()
print("ok")
"""


def _check(name: str, ok: bool, detail: str = "") -> bool:
    sym = "✅" if ok else "❌"
    extra = f" ({detail})" if detail else ""
    print(f"{sym} {name}{extra}")
    return ok


def _plc_open(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _send_modbus_reads_host() -> bool:
    """10 FC3 reads (traffic_gen-style raw MBAP+PDU)."""
    try:

        def frame(tid: int, fc: int, addr: int, qty: int) -> bytes:
            pdu = struct.pack(">BHH", fc, addr, qty)
            mbap = struct.pack(">HHHB", tid & 0xFFFF, 0, len(pdu) + 1, 1)
            return mbap + pdu

        for i in range(10):
            with socket.create_connection((PLC_HOST, PLC_PORT), timeout=3) as s:
                s.sendall(frame(i + 1, 3, 0, 5))
        return True
    except OSError:
        return False


def _send_modbus_via_axix_edge() -> bool:
    if not OT_COMPOSE.is_file():
        return False
    try:
        r = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(OT_COMPOSE),
                "exec",
                "-T",
                "axix_edge",
                "python",
                "-c",
                _MODBUS_SENDER_SCRIPT,
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        return r.returncode == 0 and "ok" in (r.stdout or "")
    except (subprocess.SubprocessError, FileNotFoundError):
        return False


def _http_json(method: str, url: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, object]:
    data = None
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    if body is not None:
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, raw


def _fetch_token() -> str | None:
    code, body = _http_json(
        "POST",
        CORE_AUTH,
        {"tenant_slug": TENANT, "username": AUTH_USER, "password": AUTH_PASS},
    )
    if code != 200 or not isinstance(body, dict):
        return None
    tok = body.get("access_token")
    return str(tok) if tok else None


def main() -> int:
    results: dict[str, bool] = {}

    plc_ok = _plc_open(PLC_HOST, PLC_PORT)
    results["plc"] = _check("PLC simulator reachable (port %s)" % PLC_PORT, plc_ok)

    traffic_ok = False
    if _send_modbus_via_axix_edge():
        traffic_ok = True
        print("(used docker compose exec axix_edge for Modbus traffic)")
    elif plc_ok:
        traffic_ok = _send_modbus_reads_host()
        if traffic_ok:
            print("(used host Modbus traffic to %s:%s)" % (PLC_HOST, PLC_PORT))
    results["traffic"] = _check("Sent 10 Modbus read frames", traffic_ok)

    print("Waiting 15s for Edge batch interval + Core pipeline …")
    time.sleep(15.0)

    edge_http_ok = False
    edge_batches = 0
    try:
        code, body = _http_json("GET", EDGE_HEALTH_URL)
        edge_http_ok = code == 200
        if isinstance(body, dict):
            tr = body.get("transport") or {}
            edge_batches = int(tr.get("batches_sent") or 0)
    except Exception:
        edge_http_ok = False
    results["edge_dashboard"] = _check("Edge dashboard responding", edge_http_ok, EDGE_HEALTH_URL)
    results["edge_transport"] = _check(
        "Edge transport sent N batches",
        edge_batches >= 1,
        f"batches_sent={edge_batches}",
    )

    ingest_ok = False
    try:
        code, _ = _http_json("GET", CORE_INGEST_HEALTH)
        ingest_ok = code == 200
    except Exception:
        ingest_ok = False
    results["core_ingest"] = _check("Core ingest /health returned 200", ingest_ok)

    kafka_ok = False
    try:
        r = subprocess.run(
            ["docker", "logs", "cyberdragon-cd-core-ingest", "--since", "10m"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        blob = ((r.stdout or "") + (r.stderr or "")).lower()
        kafka_ok = r.returncode == 0 and ("accepted" in blob or "edge_ingest" in blob)
    except (subprocess.SubprocessError, FileNotFoundError):
        kafka_ok = False
    results["kafka"] = _check(
        "Core ingest → pipeline (ingest logs, 10m)",
        kafka_ok,
        "docker logs cyberdragon-cd-core-ingest",
    )

    token = _fetch_token()
    results["auth"] = _check("Core auth login", token is not None)

    incidents_ok = False
    if token:
        url = f"{CORE_PUBLIC.rstrip('/')}/v1/incidents?tenant_id={TENANT}&limit=5"
        code, body = _http_json("GET", url, headers={"Authorization": f"Bearer {token}"})
        if code == 200 and isinstance(body, list) and body:
            from datetime import datetime, timedelta, timezone

            cut = datetime.now(timezone.utc) - timedelta(minutes=30)
            for inc in body:
                if not isinstance(inc, dict):
                    continue
                raw_ts = inc.get("created_at") or inc.get("timestamp") or inc.get("first_seen")
                if not raw_ts:
                    continue
                s = str(raw_ts)
                if s.endswith("Z"):
                    s = s[:-1] + "+00:00"
                try:
                    dt = datetime.fromisoformat(s)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    if dt >= cut:
                        incidents_ok = True
                        break
                except ValueError:
                    continue
    results["incidents"] = _check("Incidents visible on public API", incidents_ok)

    print()
    print("| Check                         | Result |")
    print("|-------------------------------|--------|")
    for k, ok in results.items():
        print(f"| {k:29} | {'PASS' if ok else 'FAIL':6} |")

    failed = [k for k, ok in results.items() if not ok]
    if failed:
        print("\nFailed:", ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
