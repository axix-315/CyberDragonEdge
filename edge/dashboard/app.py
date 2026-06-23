from __future__ import annotations

from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from edge.fingerprint.interfaces import AssetStore
from edge.storage.config import PostgresConfig

from .templates import (
    render_assets,
    render_events,
    render_health,
    render_home,
    render_sessions,
    render_security_events,
    render_ops_console,
)

PAGE_SIZE = 20

# Pakistan Standard Time (UTC+5)
PKT = timezone(timedelta(hours=5))


def _to_pkt_str(dt: datetime | None) -> str:
    """Format datetime in PKT for display. Accepts naive or aware (UTC)."""
    if dt is None:
        return "—"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(PKT).strftime("%Y-%m-%d %H:%M:%S PKT")


def _no_user() -> None:
    """Dependency when auth is disabled; no-op."""
    return None


def create_dashboard(
    asset_store: AssetStore,
    pg_config: PostgresConfig | None = None,
    use_auth: bool = False,
    session_sink: object | None = None,
    batcher: object | None = None,
) -> FastAPI:
    """
    Build the read-only FastAPI dashboard.
    If use_auth=True, JWT (cookie or Bearer) required; auth routers mounted.
    """
    app = FastAPI(title="CyberDragon Edge", docs_url=None, redoc_url=None)

    # Static files from project root (static/cyberdragonlogo_edge.png for login logo)
    _static_dir = Path(__file__).resolve().parent.parent.parent / "static"
    if _static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(_static_dir)), name="static")
        _favicon = _static_dir / "favicon.ico"
        if _favicon.is_file():

            @app.get("/favicon.ico", include_in_schema=False)
            def favicon():
                return FileResponse(_favicon, media_type="image/x-icon")

    if use_auth:
        from fastapi import HTTPException
        from edge.auth.auth import get_current_user
        from edge.auth.routers import auth as auth_router
        from edge.auth.routers import dashboard as dashboard_router

        app.include_router(auth_router.router)
        app.include_router(dashboard_router.router)

        @app.exception_handler(HTTPException)
        async def redirect_401_to_login(request: Request, exc: HTTPException):
            if exc.status_code == 401 and "text/html" in (request.headers.get("accept") or ""):
                return RedirectResponse(url="/auth/login", status_code=302)
            return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})

        user_dep = get_current_user
    else:
        user_dep = _no_user

    @app.get("/health")
    def liveness_probe() -> dict[str, Any]:
        """Unauthenticated JSON probe for platform health aggregators."""
        db_ok = _check_db(pg_config)
        return {
            "status": "ok" if db_ok else "degraded",
            "service": "edge-agent",
            "version": "1.0.0",
            "db": db_ok,
            "transport": _transport_status(batcher),
        }

    @app.get("/", response_class=HTMLResponse)
    def home(current_user: Any = Depends(user_dep)) -> str:
        assets = asset_store.list_all()
        protocol_counts: dict[str, int] = {}
        for a in assets:
            for p in a.protocols:
                protocol_counts[p] = protocol_counts.get(p, 0) + 1
        return render_home(
            len(assets),
            protocol_counts,
            transport_status=_transport_status(batcher),
            auth_enabled=use_auth,
        )

    @app.get("/assets", response_class=HTMLResponse)
    def assets_page(
        current_user: Any = Depends(user_dep),
        page: int = 1,
    ) -> str:
        assets = asset_store.list_all()
        total = len(assets)
        total_pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        page = max(1, min(page, total_pages))
        start = (page - 1) * PAGE_SIZE
        page_assets = assets[start : start + PAGE_SIZE]
        data = [
            {
                "ip": a.ip,
                "mac": a.mac,
                "vendor": a.vendor,
                "inferred_role": getattr(a, "inferred_role", "UNKNOWN"),
                "criticality": getattr(a, "criticality", "LOW"),
                "role_confidence": float(getattr(a, "role_confidence", 0.0) or 0.0),
                "model_hint": getattr(a, "model_hint", None),
                "firmware_hint": getattr(a, "firmware_hint", None),
                "protocols": sorted(a.protocols),
                "first_seen": _to_pkt_str(a.first_seen),
                "last_seen": _to_pkt_str(a.last_seen),
            }
            for a in page_assets
        ]
        return render_assets(
            data,
            page=page,
            total_pages=total_pages,
            total=total,
            auth_enabled=use_auth,
        )

    @app.get("/api/assets")
    def api_assets(
        current_user: Any = Depends(user_dep),
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        safe_limit = max(1, min(limit, 500))
        safe_offset = max(0, offset)
        assets = asset_store.list_all()
        total = len(assets)
        page_assets = assets[safe_offset : safe_offset + safe_limit]
        items = [
            {
                "ip": a.ip,
                "mac": a.mac,
                "vendor": a.vendor,
                "protocols": sorted(a.protocols),
                "first_seen": a.first_seen.isoformat() if a.first_seen else None,
                "last_seen": a.last_seen.isoformat() if a.last_seen else None,
                "inferred_role": getattr(a, "inferred_role", "UNKNOWN"),
                "criticality": getattr(a, "criticality", "LOW"),
                "role_confidence": float(getattr(a, "role_confidence", 0.0) or 0.0),
                "model_hint": getattr(a, "model_hint", None),
                "firmware_hint": getattr(a, "firmware_hint", None),
            }
            for a in page_assets
        ]
        return {
            "count": len(items),
            "total": total,
            "limit": safe_limit,
            "offset": safe_offset,
            "items": items,
        }

    @app.get("/events", response_class=HTMLResponse)
    def events_page(
        current_user: Any = Depends(user_dep),
        page: int = 1,
    ) -> str:
        total = _fetch_events_count(pg_config)
        total_pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        page = max(1, min(page, total_pages))
        offset = (page - 1) * PAGE_SIZE
        events = _fetch_recent_events(pg_config, limit=PAGE_SIZE, offset=offset)
        return render_events(
            events,
            page=page,
            total_pages=total_pages,
            total=total,
            auth_enabled=use_auth,
        )

    @app.get("/sessions", response_class=HTMLResponse)
    def sessions_page(current_user: Any = Depends(user_dep)) -> str:
        if session_sink is None or not hasattr(session_sink, "status"):
            return render_sessions([], auth_enabled=use_auth)
        status = session_sink.status()
        sessions = status.get("active_sessions", [])
        if not isinstance(sessions, list):
            sessions = []
        return render_sessions(sessions, auth_enabled=use_auth)

    @app.get("/health/ui", response_class=HTMLResponse)
    def health_page(current_user: Any = Depends(user_dep)) -> str:
        db_ok = _check_db(pg_config)
        return render_health(
            db_ok=db_ok,
            capture_ok=True,
            transport_status=_transport_status(batcher),
            auth_enabled=use_auth,
        )

    @app.get("/ops", response_class=HTMLResponse)
    def ops_page(current_user: Any = Depends(user_dep)) -> str:
        session_status = session_sink.status() if (session_sink is not None and hasattr(session_sink, "status")) else {}
        behavior_status = session_status.get("behavior_engine", {}) if isinstance(session_status, dict) else {}
        return render_ops_console(
            transport_status=_transport_status(batcher),
            session_summary=session_status if isinstance(session_status, dict) else {},
            behavior_summary=behavior_status if isinstance(behavior_status, dict) else {},
            scoring_status=_scoring_status(session_sink),
            auth_enabled=use_auth,
        )

    @app.get("/api/health")
    def api_health(current_user: Any = Depends(user_dep)) -> dict[str, Any]:
        db_ok = _check_db(pg_config)
        return {
            "status": "ok" if db_ok else "degraded",
            "db": db_ok,
            "transport": _transport_status(batcher),
        }

    @app.get("/api/rules/status")
    def api_rules_status(current_user: Any = Depends(user_dep)) -> dict[str, Any]:
        if session_sink is None or not hasattr(session_sink, "status"):
            return {"loaded_rule_ids": [], "rule_count": 0, "last_reload_at": None}
        status = session_sink.status()
        return status.get("rule_engine", {})

    @app.get("/api/behavior/status")
    def api_behavior_status(current_user: Any = Depends(user_dep)) -> dict[str, Any]:
        if session_sink is None or not hasattr(session_sink, "status"):
            return {"active_keys": 0, "states": {}, "min_samples": None, "z_threshold": None}
        status = session_sink.status()
        return status.get("behavior_engine", {})

    @app.get("/api/sessions")
    def api_sessions(
        current_user: Any = Depends(user_dep),
        limit: int = 100,
    ) -> dict[str, Any]:
        if session_sink is None or not hasattr(session_sink, "status"):
            return {"count": 0, "items": []}
        safe_limit = max(1, min(limit, 500))
        status = session_sink.status()
        sessions = status.get("active_sessions", [])
        if not isinstance(sessions, list):
            sessions = []
        items = sessions[:safe_limit]
        return {"count": len(items), "active_sessions_count": status.get("active_sessions_count", 0), "items": items}

    @app.get("/api/sessions/analytics")
    def api_sessions_analytics(
        current_user: Any = Depends(user_dep),
        protocol: str = "",
        src_ip: str = "",
        dst_ip: str = "",
    ) -> dict[str, Any]:
        if session_sink is None or not hasattr(session_sink, "status"):
            return {"count": 0, "items": [], "trend": {}, "drilldowns": {}}
        status = session_sink.status()
        sessions = status.get("active_sessions", [])
        if not isinstance(sessions, list):
            sessions = []
        filtered: list[dict[str, Any]] = []
        proto_u = protocol.strip().upper()
        for item in sessions:
            if not isinstance(item, dict):
                continue
            if proto_u and str(item.get("protocol", "")).upper() != proto_u:
                continue
            if src_ip and str(item.get("src_ip", "")) != src_ip:
                continue
            if dst_ip and str(item.get("dst_ip", "")) != dst_ip:
                continue
            filtered.append(item)
        total_packets = sum(int(x.get("packet_count", 0) or 0) for x in filtered)
        total_bytes = sum(int(x.get("byte_count", 0) or 0) for x in filtered)
        by_protocol: dict[str, int] = {}
        for item in filtered:
            p = str(item.get("protocol", "UNKNOWN"))
            by_protocol[p] = by_protocol.get(p, 0) + 1
        drilldowns = {
            "top_talkers_src": sorted(
                {str(x.get("src_ip", "")): 0 for x in filtered}.keys()
            )[:10],
            "top_targets_dst": sorted(
                {str(x.get("dst_ip", "")): 0 for x in filtered}.keys()
            )[:10],
        }
        return {
            "count": len(filtered),
            "items": filtered,
            "trend": {
                "total_packets": total_packets,
                "total_bytes": total_bytes,
                "average_bytes_per_session": (total_bytes / len(filtered)) if filtered else 0.0,
            },
            "by_protocol": by_protocol,
            "drilldowns": drilldowns,
        }

    @app.get("/api/transport/status")
    def api_transport_status(current_user: Any = Depends(user_dep)) -> dict[str, Any]:
        return _transport_status(batcher)

    @app.get("/api/scoring/status")
    def api_scoring_status(current_user: Any = Depends(user_dep)) -> dict[str, Any]:
        return _scoring_status(session_sink)

    @app.get("/security-events", response_class=HTMLResponse)
    def security_events_page(
        current_user: Any = Depends(user_dep),
        page: int = 1,
    ) -> str:
        total = _fetch_security_events_count(pg_config)
        total_pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        page = max(1, min(page, total_pages))
        offset = (page - 1) * PAGE_SIZE
        events = _fetch_recent_security_events(pg_config, limit=PAGE_SIZE, offset=offset)
        return render_security_events(
            events,
            page=page,
            total_pages=total_pages,
            total=total,
            auth_enabled=use_auth,
        )

    @app.get("/api/security-events")
    def api_security_events(
        current_user: Any = Depends(user_dep),
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        safe_limit = max(1, min(limit, 200))
        safe_offset = max(0, offset)
        items = _fetch_recent_security_events(pg_config, limit=safe_limit, offset=safe_offset)
        return {
            "count": len(items),
            "limit": safe_limit,
            "offset": safe_offset,
            "items": items,
        }

    return app


def _check_db(pg_config: PostgresConfig | None) -> bool:
    if pg_config is None:
        return False
    try:
        import psycopg
        with psycopg.connect(pg_config.connection_string()) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
        return True
    except Exception:
        return False


def _transport_status(batcher: object | None) -> dict[str, Any]:
    if batcher is None or not hasattr(batcher, "status"):
        return {
            "enabled": False,
            "in_memory_buffer_count": 0,
            "offline_buffer": None,
            "hmac_signing_enabled": False,
            "tls_pinning_enabled": False,
            "tls_pinned_fingerprints_count": 0,
        }
    raw = batcher.status()
    if not isinstance(raw, dict):
        return {
            "enabled": True,
            "in_memory_buffer_count": 0,
            "offline_buffer": None,
            "hmac_signing_enabled": False,
            "tls_pinning_enabled": False,
            "tls_pinned_fingerprints_count": 0,
        }
    cert_days = raw.get("cert_days_remaining")
    return {
        "enabled": True,
        "in_memory_buffer_count": raw.get("in_memory_buffer_count", 0),
        "offline_buffer": raw.get("offline_buffer"),
        "hmac_signing_enabled": bool(raw.get("hmac_signing_enabled", False)),
        "mtls_enabled": bool(raw.get("mtls_enabled", False)),
        "tls_pinning_enabled": bool(raw.get("tls_pinning_enabled", False)),
        "tls_pinned_fingerprints_count": int(raw.get("tls_pinned_fingerprints_count", 0)),
        "cert_days_remaining": cert_days,
        "batches_sent": int(raw.get("batches_sent", 0)),
        "next_batch_seq": int(raw.get("next_batch_seq", 0)),
        "edge_id": raw.get("edge_id"),
    }


def _scoring_status(session_sink: object | None) -> dict[str, Any]:
    if session_sink is None:
        return {"enabled": False, "confidence_profile": {}, "severity_profile": {}}
    classifier = getattr(session_sink, "event_classifier", None)
    scorer = getattr(session_sink, "severity_scorer", None)
    confidence_profile = getattr(classifier, "confidence_profile", None)
    severity_profile = getattr(scorer, "severity_profile", None)
    return {
        "enabled": bool(confidence_profile is not None and severity_profile is not None),
        "confidence_profile": _dataclass_to_dict(confidence_profile),
        "severity_profile": _dataclass_to_dict(severity_profile),
    }


def _dataclass_to_dict(value: object | None) -> dict[str, Any]:
    if value is None or not is_dataclass(value):
        return {}
    data = asdict(value)
    if isinstance(data, dict):
        return data
    return {}


def _fetch_events_count(pg_config: PostgresConfig | None) -> int:
    if pg_config is None:
        return 0
    try:
        import psycopg
        with psycopg.connect(pg_config.connection_string()) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM events")
                return cur.fetchone()[0] or 0
    except Exception:
        return 0


def _fetch_recent_events(
    pg_config: PostgresConfig | None,
    limit: int = 100,
    offset: int = 0,
) -> list[dict]:
    if pg_config is None:
        return []
    try:
        import psycopg
        with psycopg.connect(pg_config.connection_string()) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT created_at, src_ip, dst_ip, protocol, payload FROM events ORDER BY created_at DESC LIMIT %s OFFSET %s",
                    (limit, offset),
                )
                rows = cur.fetchall()
        return [
            {
                "created_at": r[0],
                "created_at_pkt": _to_pkt_str(r[0]),
                "src_ip": r[1],
                "dst_ip": r[2],
                "protocol": r[3],
                "payload": r[4] or {},
            }
            for r in rows
        ]
    except Exception:
        return []


def _fetch_security_events_count(pg_config: PostgresConfig | None) -> int:
    if pg_config is None:
        return 0
    try:
        import psycopg
        with psycopg.connect(pg_config.connection_string()) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM security_events")
                return cur.fetchone()[0] or 0
    except Exception:
        return 0


def _fetch_recent_security_events(
    pg_config: PostgresConfig | None,
    limit: int = 100,
    offset: int = 0,
) -> list[dict]:
    if pg_config is None:
        return []
    try:
        import psycopg
        with psycopg.connect(pg_config.connection_string()) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT created_at, rule_id, severity, src_ip, dst_ip, session_id, payload
                    FROM security_events
                    ORDER BY created_at DESC
                    LIMIT %s OFFSET %s
                    """,
                    (limit, offset),
                )
                rows = cur.fetchall()
        return [
            {
                "created_at": r[0],
                "created_at_pkt": _to_pkt_str(r[0]),
                "rule_id": r[1],
                "severity": r[2],
                "src_ip": r[3],
                "dst_ip": r[4],
                "session_id": r[5],
                "payload": r[6] or {},
            }
            for r in rows
        ]
    except Exception:
        return []
