#!/usr/bin/env python3
"""
Real-time terminal dashboard for CyberDragon full pipeline testing.

Run:
  python scripts/monitor_pipeline.py --tenant tenant-demo
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import requests
from rich import box
from rich.align import Align
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


# Ensure imports work when run from project root.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))


def _load_dotenv() -> None:
    try:
        from dotenv import load_dotenv
    except Exception:
        return
    load_dotenv(_PROJECT_ROOT / ".env")


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _fmt_int(value: Any) -> str:
    try:
        return f"{int(value):,}"
    except Exception:
        return "—"


def _fmt_float(value: Any, digits: int = 1) -> str:
    try:
        return f"{float(value):.{digits}f}"
    except Exception:
        return "—"


def _ago_seconds(ts: datetime | None) -> str:
    if ts is None:
        return "—"
    delta = _now_utc() - ts
    s = max(0, int(delta.total_seconds()))
    if s < 60:
        return f"{s}s ago"
    if s < 3600:
        return f"{s // 60}m ago"
    return f"{s // 3600}h ago"


def _status_dot(ok: bool | None) -> Text:
    if ok is None:
        return Text("●", style="bright_black")
    return Text("●", style=("green" if ok else "red"))


def _status_label(ok: bool | None) -> Text:
    if ok is None:
        return Text("UNKNOWN", style="bright_black")
    return Text("HEALTHY" if ok else "DOWN", style=("green" if ok else "red"))


def _http_json(url: str, *, params: dict[str, Any] | None = None, timeout: float = 3.0) -> tuple[int, Any]:
    try:
        resp = requests.get(url, params=params, timeout=timeout)
    except Exception as e:
        return 0, {"error": str(e)}
    if resp.status_code == 204:
        return resp.status_code, {}
    try:
        return resp.status_code, resp.json()
    except Exception:
        return resp.status_code, {"raw": resp.text[:2000]}


def _first_working_json(
    base_url: str,
    paths: Iterable[str],
    *,
    params: dict[str, Any] | None = None,
    timeout: float = 3.0,
) -> tuple[bool, str, int, Any]:
    base = base_url.rstrip("/")
    last: tuple[int, Any] = (0, {"error": "no attempts"})
    for p in paths:
        url = f"{base}{p}"
        status, data = _http_json(url, params=params, timeout=timeout)
        last = (status, data)
        if status == 200 and isinstance(data, (dict, list)):
            return True, url, status, data
    return False, f"{base}{next(iter(paths), '/')}", last[0], last[1]


@dataclass(slots=True)
class EdgeDbSnapshot:
    events_captured: int | None
    last_event_at: datetime | None
    alerts_generated: int | None
    latest_events: list[dict[str, Any]]


def _edge_db_snapshot(tenant_id: str) -> EdgeDbSnapshot:
    """
    Best-effort: the Edge collector DB (psycopg) contains `events` and `security_events`.
    This is used for "Events captured", "Alerts generated", and "Latest events".
    """
    try:
        from edge.storage.config import PostgresConfig
    except Exception:
        return EdgeDbSnapshot(None, None, None, [])

    try:
        pg_cfg = PostgresConfig.from_env()
    except Exception:
        return EdgeDbSnapshot(None, None, None, [])

    try:
        import psycopg
    except Exception:
        return EdgeDbSnapshot(None, None, None, [])

    events_captured: int | None = None
    alerts_generated: int | None = None
    last_event_at: datetime | None = None
    latest_events: list[dict[str, Any]] = []

    try:
        with psycopg.connect(pg_cfg.connection_string()) as conn:
            with conn.cursor() as cur:
                # events table has no tenant_id in this Edge build; keep tenant param for future-proofing.
                cur.execute("SELECT COUNT(*) FROM events")
                events_captured = int(cur.fetchone()[0] or 0)

                cur.execute("SELECT MAX(created_at) FROM events")
                last_event_at = cur.fetchone()[0] or None
                if isinstance(last_event_at, datetime) and last_event_at.tzinfo is None:
                    last_event_at = last_event_at.replace(tzinfo=timezone.utc)

                cur.execute("SELECT COUNT(*) FROM security_events")
                alerts_generated = int(cur.fetchone()[0] or 0)

                cur.execute(
                    "SELECT created_at, src_ip, dst_ip, protocol, payload "
                    "FROM events ORDER BY created_at DESC LIMIT 3"
                )
                rows = cur.fetchall() or []
                for (created_at, src_ip, dst_ip, protocol, payload) in rows:
                    ts = created_at
                    if isinstance(ts, datetime) and ts.tzinfo is None:
                        ts = ts.replace(tzinfo=timezone.utc)
                    latest_events.append(
                        {
                            "created_at": ts,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "protocol": protocol,
                            "payload": payload or {},
                        }
                    )
    except Exception:
        return EdgeDbSnapshot(None, None, None, [])

    return EdgeDbSnapshot(events_captured, last_event_at, alerts_generated, latest_events)


async def _timescale_events_count(*, tenant_id: str, dsn: str | None) -> int | None:
    if not dsn:
        return None
    try:
        import asyncpg  # type: ignore
    except Exception:
        return None

    async def _query() -> int:
        conn = await asyncpg.connect(dsn=dsn)
        try:
            row = await conn.fetchrow(
                "SELECT COUNT(*) AS c FROM normalized_events WHERE tenant_id=$1",
                tenant_id,
            )
            if not row:
                return 0
            return int(row["c"] or 0)
        finally:
            await conn.close()

    try:
        return await asyncio.wait_for(_query(), timeout=3.0)
    except Exception:
        return None


def _infer_ot_it_counts(edge_assets_payload: Any) -> tuple[int | None, int | None, int | None]:
    """
    Heuristic split:
    - OT asset: speaks MODBUS/DNP3/OPCUA
    - IT asset: everything else
    """
    if not isinstance(edge_assets_payload, dict):
        return None, None, None
    items = edge_assets_payload.get("items")
    total = edge_assets_payload.get("total")
    if not isinstance(items, list):
        return None, None, int(total) if isinstance(total, int) else None

    ot = 0
    it = 0
    for a in items:
        if not isinstance(a, dict):
            continue
        protos = a.get("protocols") or []
        protos_u = {str(p).upper() for p in protos} if isinstance(protos, list) else set()
        if protos_u.intersection({"MODBUS", "DNP3", "OPCUA", "OPC-UA"}):
            ot += 1
        else:
            it += 1
    total_n = None
    if isinstance(total, int):
        total_n = total
    else:
        total_n = ot + it
    return ot, it, total_n


def _render_header(*, core_ok: bool | None, edge_ok: bool | None, tenant_id: str) -> Panel:
    line = Text()
    line.append("Core: ")
    line.append_text(_status_dot(core_ok))
    line.append(" ")
    line.append_text(_status_label(core_ok))
    line.append("    ")
    line.append("Edge: ")
    line.append_text(_status_dot(edge_ok))
    line.append(" ")
    line.append_text(_status_label(edge_ok))
    line.append("    ")
    line.append(f"Tenant: {tenant_id}")
    return Panel(Align.left(line), title="CyberDragon Pipeline Monitor", border_style="cyan", box=box.DOUBLE)


def _kv_panel(title: str, left: list[tuple[str, str]], right: list[tuple[str, str]]) -> Panel:
    t = Table.grid(expand=True)
    t.add_column(ratio=1)
    t.add_column(width=3, justify="center")
    t.add_column(ratio=1)

    left_tbl = Table.grid(padding=(0, 1))
    left_tbl.add_column(justify="left")
    left_tbl.add_column(justify="right")
    for k, v in left:
        left_tbl.add_row(f"{k}", Text(v, style="bold"))

    right_tbl = Table.grid(padding=(0, 1))
    right_tbl.add_column(justify="left")
    right_tbl.add_column(justify="right")
    for k, v in right:
        right_tbl.add_row(f"{k}", Text(v, style="bold"))

    t.add_row(left_tbl, Text("│", style="bright_black"), right_tbl)
    return Panel(t, title=title, border_style="bright_black", box=box.SQUARE)


def _list_panel(title: str, rows: list[str]) -> Panel:
    if not rows:
        body = Text("—", style="bright_black")
    else:
        body = Text("\n".join(rows))
    return Panel(body, title=title, border_style="bright_black", box=box.SQUARE)


def _incident_rows(payload: Any) -> list[str]:
    items: list[dict[str, Any]] = []
    if isinstance(payload, list):
        items = [x for x in payload if isinstance(x, dict)]
    elif isinstance(payload, dict):
        raw = payload.get("items") or payload.get("incidents") or payload.get("data") or []
        if isinstance(raw, list):
            items = [x for x in raw if isinstance(x, dict)]

    out: list[str] = []
    for inc in items[:3]:
        sev = str(inc.get("severity") or inc.get("level") or "—").upper()
        title = str(inc.get("title") or inc.get("name") or inc.get("summary") or "Incident")
        code = str(inc.get("tactic_id") or inc.get("technique_id") or inc.get("mitre_id") or inc.get("rule_id") or "—")
        ts_raw = inc.get("created_at") or inc.get("timestamp") or inc.get("time")
        ts_txt = "—"
        if isinstance(ts_raw, str) and ts_raw:
            ts_txt = ts_raw[11:19] if len(ts_raw) >= 19 else ts_raw
        elif isinstance(ts_raw, (int, float)):
            ts_txt = datetime.fromtimestamp(float(ts_raw), tz=timezone.utc).strftime("%H:%M:%S")
        out.append(f"{ts_txt:<10}  {sev:<8} {title[:30]:<30} ({code})")
    return out


def _event_rows(events: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []
    for e in events[:3]:
        ts = e.get("created_at")
        if isinstance(ts, datetime):
            ts_txt = ts.astimezone(timezone.utc).strftime("%H:%M:%S")
        else:
            ts_txt = "—"
        proto = str(e.get("protocol") or "—")
        src = str(e.get("src_ip") or "—")
        dst = str(e.get("dst_ip") or "—")
        payload = e.get("payload") or {}
        tag = "normal"
        try:
            blob = json.dumps(payload, default=str).lower()
            if "alert" in blob or "critical" in blob or "severity" in blob:
                tag = "ALERT"
        except Exception:
            pass
        out.append(f"{ts_txt:<10}  {proto:<10} {src}→{dst}  [{tag}]")
    return out


def _vault_line(payload: Any) -> tuple[str, str]:
    if not isinstance(payload, dict):
        return "—", "—"
    integrity = payload.get("integrity") or payload.get("status") or payload.get("ok")
    ok: bool | None
    if isinstance(integrity, bool):
        ok = integrity
    elif isinstance(integrity, str):
        ok = integrity.lower() in {"ok", "true", "intact", "valid", "passed"}
    else:
        ok = None
    count = payload.get("chain_entries") or payload.get("entries") or payload.get("count")
    count_s = _fmt_int(count)
    integrity_s = "✓ intact" if ok is True else ("✗ broken" if ok is False else "—")
    return count_s, integrity_s


async def run_monitor(*, tenant_id: str, refresh: float, log_path: str | None) -> None:
    console = Console()

    # URLs (env overridable)
    edge_base = os.getenv("EDGE_BASE_URL", "http://localhost:18080").rstrip("/")
    core_base = os.getenv("CORE_BASE_URL", "http://localhost:18100").rstrip("/")
    vault_base = os.getenv("VAULT_URL", "http://localhost:18091").rstrip("/")
    risk_base = os.getenv("RISK_URL", core_base).rstrip("/")

    # Timescale / core DB DSN (env overridable)
    core_db_dsn = (
        os.getenv("CORE_DATABASE_URL")
        or os.getenv("TIMESCALE_DATABASE_URL")
        or os.getenv("DATABASE_URL")
        or os.getenv("PG_DSN")
        or ""
    ).strip() or None

    logger = logging.getLogger("pipeline_monitor")
    if log_path:
        logger.setLevel(logging.INFO)
        fh = logging.FileHandler(log_path)
        fh.setFormatter(logging.Formatter("%(asctime)sZ %(levelname)s %(message)s"))
        logger.addHandler(fh)

    edge_ok: bool | None = None
    core_ok: bool | None = None

    with Live(console=console, auto_refresh=False, transient=False) as live:
        try:
            while True:
                # Edge health
                edge_health_ok, _, _, edge_health = _first_working_json(
                    edge_base,
                    ("/api/health", "/health", "/api/v1/health"),
                    timeout=2.0,
                )
                edge_ok = True if edge_health_ok else False

                # Core health
                core_health_ok, _, _, core_health = _first_working_json(
                    core_base,
                    ("/health", "/v1/health", "/"),
                    timeout=2.0,
                )
                core_ok = True if core_health_ok else False

                # Edge assets (for OT/IT heuristic)
                _, _, _, edge_assets = _first_working_json(
                    edge_base,
                    ("/api/assets", "/assets"),
                    params={"limit": 500, "offset": 0},
                    timeout=3.0,
                )
                ot_assets, it_assets, _total_assets = _infer_ot_it_counts(edge_assets)

                # Edge transport status -> queue depth proxy
                _, _, _, edge_transport = _first_working_json(
                    edge_base,
                    ("/api/transport/status", "/stats", "/api/stats"),
                    timeout=3.0,
                )
                queue_depth = None
                if isinstance(edge_transport, dict):
                    offline = edge_transport.get("offline_buffer") or {}
                    if isinstance(offline, dict) and "buffered_event_count" in offline:
                        queue_depth = offline.get("buffered_event_count")

                # Edge DB: events/security events/latest events
                edge_db = await asyncio.to_thread(_edge_db_snapshot, tenant_id)

                # Core incidents
                _, _, _, core_incidents = _first_working_json(
                    core_base,
                    ("/v1/incidents", "/incidents", "/api/v1/incidents"),
                    params={"tenant_id": tenant_id, "limit": 3},
                    timeout=4.0,
                )
                active_incidents = None
                if isinstance(core_incidents, dict):
                    if isinstance(core_incidents.get("count"), int):
                        active_incidents = int(core_incidents["count"])
                    else:
                        items = core_incidents.get("items") or core_incidents.get("incidents") or core_incidents.get("data") or []
                        if isinstance(items, list):
                            active_incidents = len(items)
                elif isinstance(core_incidents, list):
                    active_incidents = len(core_incidents)

                # Core assets (best-effort; used only as a "graph nodes" proxy if nothing else exists)
                _, _, _, core_assets = _first_working_json(
                    core_base,
                    ("/v1/assets", "/api/v1/assets"),
                    params={"tenant_id": tenant_id},
                    timeout=4.0,
                )
                graph_nodes = None
                if isinstance(core_assets, dict):
                    items = core_assets.get("items") or core_assets.get("assets") or core_assets.get("data") or []
                    if isinstance(items, list):
                        graph_nodes = len(items)
                elif isinstance(core_assets, list):
                    graph_nodes = len(core_assets)

                # Risk score
                _, _, _, core_risk = _first_working_json(
                    risk_base,
                    ("/v1/risk/tenant", "/api/v1/risk/tenant"),
                    params={"tenant_id": tenant_id},
                    timeout=3.0,
                )
                risk_score = None
                if isinstance(core_risk, dict):
                    risk_score = core_risk.get("risk_score") or core_risk.get("score") or core_risk.get("tenant_risk_score")

                # Vault verify
                _, _, _, vault_verify = _first_working_json(
                    vault_base,
                    ("/verify", "/v1/verify"),
                    params={"tenant_id": tenant_id},
                    timeout=3.0,
                )
                vault_entries, vault_integrity = _vault_line(vault_verify)

                # Timescale count
                timescale_count = await _timescale_events_count(tenant_id=tenant_id, dsn=core_db_dsn)

                # Derived numbers
                events_sent_to_core = timescale_count
                failed_sends = 0  # not exposed by Edge transport status today

                # Build panels
                header = _render_header(core_ok=core_ok, edge_ok=edge_ok, tenant_id=tenant_id)
                edge_panel = _kv_panel(
                    "EDGE STATUS",
                    left=[
                        ("Events captured:", _fmt_int(edge_db.events_captured)),
                        ("Events sent to Core:", _fmt_int(events_sent_to_core)),
                        ("OT assets discovered:", _fmt_int(ot_assets)),
                        ("Alerts generated:", _fmt_int(edge_db.alerts_generated)),
                    ],
                    right=[
                        ("Queue depth:", _fmt_int(queue_depth if queue_depth is not None else 0)),
                        ("Failed sends:", _fmt_int(failed_sends)),
                        ("IT assets:", _fmt_int(it_assets)),
                        ("Last event:", _ago_seconds(edge_db.last_event_at)),
                    ],
                )

                core_panel = _kv_panel(
                    "CORE PIPELINE",
                    left=[
                        ("Kafka lag (ingest):", "—"),
                        ("Events in TimescaleDB:", _fmt_int(timescale_count)),
                        ("Active incidents:", _fmt_int(active_incidents)),
                    ],
                    right=[
                        ("Kafka lag (normalize):", "—"),
                        ("Graph nodes:", _fmt_int(graph_nodes)),
                        ("Risk score:", _fmt_float(risk_score, 1)),
                    ],
                )

                incidents_panel = _list_panel("LATEST INCIDENTS", _incident_rows(core_incidents))
                events_panel = _list_panel("LATEST EVENTS FROM EDGE", _event_rows(edge_db.latest_events))
                vault_panel = _list_panel("EVIDENCE VAULT", [f"Chain entries: {vault_entries}   Integrity: {vault_integrity}"])

                layout = Layout()
                layout.split_column(
                    Layout(header, size=3),
                    Layout(edge_panel, size=7),
                    Layout(core_panel, size=7),
                    Layout(incidents_panel, size=6),
                    Layout(events_panel, size=6),
                    Layout(vault_panel, size=3),
                )

                live.update(layout, refresh=True)
                live.refresh()

                if logger.handlers:
                    logger.info(
                        "edge_ok=%s core_ok=%s captured=%s sent=%s alerts=%s queue=%s risk=%s vault_entries=%s vault_integrity=%s",
                        edge_ok,
                        core_ok,
                        edge_db.events_captured,
                        events_sent_to_core,
                        edge_db.alerts_generated,
                        queue_depth,
                        risk_score,
                        vault_entries,
                        vault_integrity,
                    )

                await asyncio.sleep(refresh)
        except KeyboardInterrupt:
            # Clean exit: Live context restores terminal.
            return


def _parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="CyberDragon pipeline monitor (Rich TUI).")
    p.add_argument("--tenant", default=os.getenv("TENANT_ID", "tenant-demo"), help="Tenant id (default: tenant-demo)")
    p.add_argument("--refresh", type=float, default=2.0, help="Refresh interval seconds (default: 2)")
    p.add_argument("--log", default=None, help="Optional log file path (also write metrics)")
    return p.parse_args(argv)


def main(argv: list[str]) -> int:
    _load_dotenv()
    args = _parse_args(argv)
    try:
        asyncio.run(run_monitor(tenant_id=args.tenant, refresh=float(args.refresh), log_path=args.log))
    except Exception as e:
        Console(stderr=True).print(f"[red]monitor failed:[/red] {e!r}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

