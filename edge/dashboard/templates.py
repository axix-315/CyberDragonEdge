from __future__ import annotations

KALI_CSS = """
:root {
    --bg-primary: #0d1117;
    --bg-secondary: #161b22;
    --bg-card: #1c2333;
    --border: #30363d;
    --text-primary: #e6edf3;
    --text-secondary: #8b949e;
    --accent-green: #00ff41;
    --accent-cyan: #00d4ff;
    --accent-red: #ff3333;
    --accent-yellow: #ffd700;
    --font-mono: 'Courier New', 'Lucida Console', monospace;
}
* { margin:0; padding:0; box-sizing:border-box; }
body {
    background: var(--bg-primary);
    color: var(--text-primary);
    font-family: var(--font-mono);
    font-size: 14px;
    min-height: 100vh;
}


.logo {
    text-align: center;
    margin-bottom: 13px !important;
    
}
.logo-img {
    text-align: center;
    
}
.logo-img img {
    margin-bottom: 0 !important;
}
.topbar {
    background: var(--bg-secondary);
    border-bottom: 1px solid var(--accent-green);
    padding: 12px 24px;
    display: flex;
    align-items: center;
    justify-content: space-between;
}
.topbar .logo {
    font-size: 20px;
    font-weight: bold;
    color: var(--accent-green);
    letter-spacing: 2px;
}
.topbar .logo span { color: var(--accent-cyan); }
.topbar .status {
    font-size: 12px;
    color: var(--accent-green);
}
.topbar .status .dot {
    display: inline-block;
    width: 8px; height: 8px;
    background: var(--accent-green);
    border-radius: 50%;
    margin-right: 6px;
    animation: pulse 2s infinite;
}
.topbar .topbar-right {
    display: flex;
    align-items: center;
    gap: 20px;
}
.topbar .logout-btn {
    font-size: 11px;
    letter-spacing: 1px;
    color: var(--text-secondary);
    text-decoration: none;
    padding: 6px 12px;
    border: 1px solid var(--border);
    border-radius: 4px;
    transition: color 0.2s, border-color 0.2s;
}
.topbar .logout-btn:hover {
    color: var(--accent-red);
    border-color: var(--accent-red);
}
@keyframes pulse {
    0%,100% { opacity:1; }
    50% { opacity:0.3; }
}e
nav {
    background: var(--bg-secondary);
    border-bottom: 1px solid var(--border);
    padding: 0 24px;
    display: flex; gap: 0;
}
nav a {
    color: var(--text-secondary);
    text-decoration: none;
    padding: 10px 20px;
    border-bottom: 2px solid transparent;
    transition: all 0.2s;
    font-size: 13px;
    letter-spacing: 1px;
}
nav a:hover, nav a.active {
    color: var(--accent-green);
    border-bottom-color: var(--accent-green);
    background: rgba(0,255,65,0.05);
}
.container { padding: 24px; max-width: 1400px; margin: 0 auto; }
.pagination {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    margin-top: 20px;
    flex-wrap: wrap;
}
.pagination a, .pagination span {
    padding: 8px 12px;
    color: var(--text-secondary);
    text-decoration: none;
    border: 1px solid var(--border);
    border-radius: 4px;
    font-size: 13px;
}
.pagination a:hover {
    color: var(--accent-green);
    border-color: var(--accent-green);
}e
    font-weight: bold;
}
.pagination .disabled {
    opacity: 0.5;
    pointer-events: none;
}
.pagination .info {
    margin-right: 12px;
    color: var(--text-secondary);
    font-size: 12px;
}
.stats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 16px;
    margin-bottom: 24px;
}
.stat-card {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 20px;
    text-align: center;
}
.stat-card .label {
    color: var(--text-secondary);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 2px;
    margin-bottom: 8px;
}
.stat-card .value {
    font-size: 32px;
    font-weight: bold;
    color: var(--accent-green);
}
.stat-card .value.cyan { color: var(--accent-cyan); }
.stat-card .value.yellow { color: var(--accent-yellow); }
.card {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 6px;
    margin-bottom: 20px;
    overflow: hidden;
}
.card-header {
    background: var(--bg-secondary);
    padding: 12px 20px;
    border-bottom: 1px solid var(--border);
    font-size: 13px;
    color: var(--accent-cyan);
    letter-spacing: 1px;
    text-transform: uppercase;
}
table {e
    width: 100%;
    border-collapse: collapse;
}
th {
    background: var(--bg-secondary);
    color: var(--accent-green);
    font-size: 11px;
    letter-spacing: 1px;
    text-transform: uppercase;
    padding: 10px 16px;
    text-align: left;
    border-bottom: 1px solid var(--border);
}
td {
    padding: 10px 16px;
    border-bottom: 1px solid var(--border);
    font-size: 13px;
    color: var(--text-primary);
}
tr:hover td { background: rgba(0,255,65,0.03); }
.protocol-badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 3px;
    font-size: 11px;
    font-weight: bold;
    margin-right: 4px;
    letter-spacing: 1px;
    background: #21262d;
    color: var(--text-secondary);
    border: 1px solid var(--border);
}
.protocol-badge.modbus { background: #1a3a1a; color: #00ff41; border-color: #00ff41; }
.protocol-badge.dnp3 { background: #1a2a3a; color: #00d4ff; border-color: #00d4ff; }
.protocol-badge.opcua { background: #3a3a1a; color: #ffd700; border-color: #ffd700; }
.protocol-badge.rdp, .protocol-badge.ssh, .protocol-badge.smb, .protocol-badge.ldap { border-color: #ff8c00; color: #ff8c00; }
.protocol-badge.http, .protocol-badge.https, .protocol-badge.dns, .protocol-badge.ntp { border-color: #1e90ff; color: #1e90ff; }
.protocol-badge.mqtt, .protocol-badge.amqp { border-color: #ff1493; color: #ff1493; }
.health-ok { color: var(--accent-green); }
.health-err { color: var(--accent-red); }
.terminal-box {
    background: #000;
    border: 1px solid var(--accent-green);
    border-radius: 4px;
    padding: 16px;
    font-size: 13px;
    color: var(--accent-green);
    white-space: pre-wrap;
    max-height: 300px;
    overflow-y: auto;
}
.footer {
    text-align: center;
    padding: 20px;
    color: var(--text-secondary);
    font-size: 11px;
    border-top: 1px solid var(--border);
    margin-top: 40px;
}
"""


def _protocol_badges(protocols: list[str]) -> str:
    badges = []
    for p in sorted(protocols):
        css_class = p.lower()
        badges.append(f'<span class="protocol-badge {css_class}">{p}</span>')
    return " ".join(badges)


def base_page(title: str, nav_active: str, body: str, auth_enabled: bool = False) -> str:
    topbar_right = """<div class="topbar-right">
  <div class="status"><span class="dot"></span>PASSIVE MODE &bull; ZERO INJECTION</div>
  <a href="/auth/logout" class="logout-btn">[ LOGOUT ]</a>
</div>""" if auth_enabled else """<div class="status"><span class="dot"></span>PASSIVE MODE &bull; ZERO INJECTION</div>"""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CyberDragon Edge &mdash; {title}</title>
<link rel="icon" href="/static/favicon.ico?v=2" type="image/x-icon">
<link rel="icon" href="/static/favicon-96x96.png?v=2" type="image/png" sizes="96x96">
<link rel="icon" href="/static/favicon-64x64.png?v=2" type="image/png" sizes="64x64">
<link rel="apple-touch-icon" href="/static/favicon-96x96.png?v=2" sizes="96x96">
<style>{KALI_CSS}</style>
</head>
<body>
<div class="topbar">
  <div class="logo">CYBER<span>DRAGON</span> // EDGE COLLECTOR</div>
  {topbar_right}
</div>
<nav>
  <a href="/" class="{'active' if nav_active=='home' else ''}">[ DASHBOARD ]</a>
  <a href="/assets" class="{'active' if nav_active=='assets' else ''}">[ ASSETS ]</a>
  <a href="/sessions" class="{'active' if nav_active=='sessions' else ''}">[ SESSIONS ]</a>
  <a href="/events" class="{'active' if nav_active=='events' else ''}">[ EVENTS ]</a>
  <a href="/security-events" class="{'active' if nav_active=='security-events' else ''}">[ SECURITY EVENTS ]</a>
  <a href="/ops" class="{'active' if nav_active=='ops' else ''}">[ OPS ]</a>
  <a href="/health/ui" class="{'active' if nav_active=='health' else ''}">[ HEALTH ]</a>
</nav>
<div class="container">{body}</div>
<div class="footer">CyberDragon Edge Collector v1 &bull; ICS/OT Passive Monitor &bull; 127.0.0.1 ONLY</div>
</body></html>"""


def render_home(
    asset_count: int,
    protocol_counts: dict[str, int],
    transport_status: dict | None = None,
    auth_enabled: bool = False,
) -> str:
    modbus_c = protocol_counts.get("MODBUS", 0)
    dnp3_c = protocol_counts.get("DNP3", 0)
    opcua_c = protocol_counts.get("OPCUA", 0)
    transport_status = transport_status or {}
    offline_buffer = transport_status.get("offline_buffer") or {}
    offline_count = offline_buffer.get("buffered_event_count", 0)
    transport_enabled = "ENABLED" if transport_status.get("enabled") else "DISABLED"
    body = f"""
<h2 style="color:var(--accent-green);margin-bottom:20px;">// SYSTEM OVERVIEW</h2>
<div class="stats-grid">
  <div class="stat-card"><div class="label">Total Assets</div><div class="value">{asset_count}</div></div>
  <div class="stat-card"><div class="label">Modbus</div><div class="value">{modbus_c}</div></div>
  <div class="stat-card"><div class="label">DNP3</div><div class="value cyan">{dnp3_c}</div></div>
  <div class="stat-card"><div class="label">OPC-UA</div><div class="value yellow">{opcua_c}</div></div>
  <div class="stat-card"><div class="label">Offline Buffer</div><div class="value cyan">{offline_count}</div></div>
</div>
<div class="card">
  <div class="card-header">// Edge Collector Status</div>
  <div class="terminal-box">root@cyberdragon:~# edge-collector --status
[+] Capture engine ............. ACTIVE (passive)
[+] Protocol parsers ........... LOADED (Modbus/DNP3/OPC-UA)
[+] Asset fingerprinting ....... RUNNING
[+] PostgreSQL store ........... CONNECTED
[+] Transport .................. {transport_enabled}
[+] Offline buffer depth ....... {offline_count}
[+] Packet injection ........... DISABLED (enforced)
[+] Active scanning ............ DISABLED (enforced)
[+] Dashboard .................. 127.0.0.1:8000
[+] Assets tracked: {asset_count}</div>
</div>"""
    return base_page("Dashboard", "home", body, auth_enabled)


def _pagination_html(base_url: str, page: int, total_pages: int, total: int) -> str:
    """Build pagination bar: Prev | 1 2 3 ... | Next."""
    if total_pages <= 1:
        return f'<div class="pagination"><span class="info">Page 1 of 1 ({total} total)</span></div>'
    parts = [f'<div class="pagination"><span class="info">Page {page} of {total_pages} ({total} total)</span>']
    prev_url = f"{base_url}?page={page - 1}" if page > 1 else "#"
    parts.append(f'<a href="{prev_url}" class="{"disabled" if page <= 1 else ""}">Prev</a>')
    # Show page numbers: first, last, and around current
    for p in range(1, total_pages + 1):
        if p == 1 or p == total_pages or abs(p - page) <= 2:
            url = f"{base_url}?page={p}" if p != page else "#"
            cls = "current" if p == page else ""
            parts.append(f'<a href="{url}" class="{cls}">{p}</a>' if p != page else f'<span class="current">{p}</span>')
        elif abs(p - page) == 3:
            parts.append("<span>…</span>")
    next_url = f"{base_url}?page={page + 1}" if page < total_pages else "#"
    parts.append(f'<a href="{next_url}" class="{"disabled" if page >= total_pages else ""}">Next</a>')
    parts.append("</div>")
    return "\n".join(parts)


def render_assets(
    assets: list[dict],
    page: int = 1,
    total_pages: int = 1,
    total: int = 0,
    auth_enabled: bool = False,
) -> str:
    rows = ""
    for a in assets:
        protocols = a.get("protocols", [])
        badges = _protocol_badges(protocols)
        mac = a.get("mac") or "—"
        vendor = a.get("vendor") or "—"
        role = a.get("inferred_role") or "UNKNOWN"
        criticality = a.get("criticality") or "LOW"
        confidence = a.get("role_confidence")
        confidence_txt = f"{int((confidence or 0.0) * 100)}%" if isinstance(confidence, (int, float)) else "0%"
        model_hint = a.get("model_hint") or "—"
        firmware_hint = a.get("firmware_hint") or "—"
        first = a.get("first_seen") or "—"
        last = a.get("last_seen") or "—"
        rows += (
            f"<tr><td>{a['ip']}</td><td>{mac}</td><td>{vendor}</td>"
            f"<td>{role}</td><td>{criticality}</td><td>{confidence_txt}</td>"
            f"<td>{model_hint}</td><td>{firmware_hint}</td><td>{badges}</td><td>{first}</td><td>{last}</td></tr>\n"
        )
    pagination = _pagination_html("/assets", page, total_pages, total)
    body = f"""
<h2 style="color:var(--accent-green);margin-bottom:20px;">// DISCOVERED ASSETS ({total})</h2>
<div class="card">
  <table>
    <thead><tr><th>IP</th><th>MAC</th><th>Vendor</th><th>Role</th><th>Criticality</th><th>Confidence</th><th>Model Hint</th><th>Firmware Hint</th><th>Protocols</th><th>First Seen</th><th>Last Seen</th></tr></thead>
    <tbody>{rows if rows else '<tr><td colspan="11" style="text-align:center;color:var(--text-secondary);">No assets discovered yet</td></tr>'}</tbody>
  </table>
  {pagination}
</div>"""
    return base_page("Assets", "assets", body, auth_enabled)


def _event_details(payload: dict) -> str:
    """Human-readable details from event payload (OT + IT/IIoT metadata)."""
    if not payload:
        return "—"
    parts = []
    # OT: function_code, message_type, action_type, object_reference
    if "function_code" in payload:
        fc = payload["function_code"]
        parts.append(f"FC=0x{fc:02X}" if isinstance(fc, int) else str(fc))
    if "message_type" in payload:
        parts.append(f"msg={payload['message_type']}")
    if "is_master_to_outstation" in payload and payload["is_master_to_outstation"] is not None:
        parts.append("M→O" if payload["is_master_to_outstation"] else "O→M")
    if "action_type" in payload:
        parts.append(str(payload["action_type"]))
    if "object_reference" in payload and payload["object_reference"]:
        parts.append(f"ref={payload['object_reference']}")
    # IT/IIoT metadata: action, user_hint (e.g. RDP SESSION_START, SSH version, HTTPS SNI)
    if "action" in payload and payload["action"]:
        parts.append(str(payload["action"]))
    if "user_hint" in payload and payload["user_hint"]:
        parts.append(str(payload["user_hint"])[:48])
    return " ".join(parts) if parts else "—"


def render_events(
    events: list[dict],
    page: int = 1,
    total_pages: int = 1,
    total: int = 0,
    auth_enabled: bool = False,
) -> str:
    rows = ""
    for e in events:
        ts = e.get("created_at_pkt") or str(e.get("created_at", ""))[:19]
        payload = e.get("payload") or {}
        details = _event_details(payload)
        control = "Yes" if payload.get("is_control") else ("—" if "is_control" not in payload else "No")
        safety = "Yes" if payload.get("safety_impact") else ("—" if "safety_impact" not in payload else "No")
        exposure = "Yes" if payload.get("external_exposure") else ("—" if "external_exposure" not in payload else "No")
        rows += f"<tr><td>{ts}</td><td>{e.get('src_ip','')}</td><td>{e.get('dst_ip','')}</td><td>{e.get('protocol','')}</td><td>{details}</td><td>{control}</td><td>{safety}</td><td>{exposure}</td></tr>\n"
    pagination = _pagination_html("/events", page, total_pages, total)
    body = f"""
<h2 style="color:var(--accent-green);margin-bottom:20px;">// RECENT EVENTS ({total})</h2>
<div class="card">
  <table>
    <thead><tr><th>Timestamp (PKT)</th><th>Source IP</th><th>Dest IP</th><th>Protocol</th><th>Details</th><th>Control</th><th>Safety</th><th>Exposure</th></tr></thead>
    <tbody>{rows if rows else '<tr><td colspan="8" style="text-align:center;color:var(--text-secondary);">No events recorded yet</td></tr>'}</tbody>
  </table>
  {pagination}
</div>"""
    return base_page("Events", "events", body, auth_enabled)


def render_health(
    db_ok: bool,
    capture_ok: bool,
    transport_status: dict | None = None,
    auth_enabled: bool = False,
) -> str:
    db_cls = "health-ok" if db_ok else "health-err"
    db_txt = "CONNECTED" if db_ok else "DISCONNECTED"
    cap_cls = "health-ok" if capture_ok else "health-err"
    cap_txt = "ACTIVE" if capture_ok else "INACTIVE"
    transport_status = transport_status or {}
    transport_enabled = transport_status.get("enabled", False)
    transport_cls = "health-ok" if transport_enabled else "health-err"
    transport_txt = "ENABLED" if transport_enabled else "DISABLED"
    offline_count = (transport_status.get("offline_buffer") or {}).get("buffered_event_count", 0)
    cert_days = transport_status.get("cert_days_remaining")
    if cert_days is None:
        cert_line = "[*] mTLS client cert ........... <span class=\"health-ok\">N/A</span>"
    elif int(cert_days) < 0:
        cert_line = f"[!] mTLS client cert ........... <span class=\"health-err\">EXPIRED ({cert_days}d)</span>"
    elif int(cert_days) < 30:
        cert_line = f"[!] mTLS client cert ........... <span class=\"health-err\">{cert_days} days remaining</span>"
    else:
        cert_line = f"[*] mTLS client cert ........... <span class=\"health-ok\">{cert_days} days remaining</span>"
    body = f"""
<h2 style="color:var(--accent-green);margin-bottom:20px;">// HEALTH CHECK</h2>
<div class="card">
  <div class="terminal-box">root@cyberdragon:~# health-check
[{'*' if db_ok else '!'}] PostgreSQL ................. <span class="{db_cls}">{db_txt}</span>
[{'*' if capture_ok else '!'}] Capture engine ............. <span class="{cap_cls}">{cap_txt}</span>
[{'*' if transport_enabled else '!'}] Transport ................. <span class="{transport_cls}">{transport_txt}</span>
{cert_line}
[*] Offline buffer depth ....... <span class="health-ok">{offline_count}</span>
[*] Packet injection ........... <span class="health-ok">DISABLED</span>
[*] Active scanning ............ <span class="health-ok">DISABLED</span></div>
</div>"""
    return base_page("Health", "health", body, auth_enabled)


def render_security_events(
    events: list[dict],
    page: int = 1,
    total_pages: int = 1,
    total: int = 0,
    auth_enabled: bool = False,
) -> str:
    rows = ""
    for e in events:
        ts = e.get("created_at_pkt") or str(e.get("created_at", ""))[:19]
        payload = e.get("payload") or {}
        tags = ", ".join(payload.get("tags", [])) if isinstance(payload.get("tags"), list) else "—"
        zone_pair = f"{payload.get('source_zone', 'UNKNOWN')} → {payload.get('destination_zone', 'UNKNOWN')}"
        rows += (
            f"<tr><td>{ts}</td><td>{e.get('rule_id','')}</td><td>{e.get('severity','')}</td>"
            f"<td>{e.get('src_ip','')}</td><td>{e.get('dst_ip','')}</td><td>{zone_pair}</td>"
            f"<td>{e.get('session_id','')}</td><td>{tags}</td></tr>\n"
        )
    pagination = _pagination_html("/security-events", page, total_pages, total)
    body = f"""
<h2 style="color:var(--accent-green);margin-bottom:20px;">// SECURITY EVENTS ({total})</h2>
<div class="card">
  <table>
    <thead><tr><th>Timestamp (PKT)</th><th>Rule</th><th>Severity</th><th>Source IP</th><th>Dest IP</th><th>Zones</th><th>Session</th><th>Tags</th></tr></thead>
    <tbody>{rows if rows else '<tr><td colspan="8" style="text-align:center;color:var(--text-secondary);">No security events yet</td></tr>'}</tbody>
  </table>
  {pagination}
</div>"""
    return base_page("Security Events", "security-events", body, auth_enabled)


def render_sessions(
    sessions: list[dict],
    auth_enabled: bool = False,
) -> str:
    rows = ""
    for s in sessions:
        last_seen = s.get("last_seen") or "—"
        rows += (
            f"<tr><td>{s.get('session_id','')}</td><td>{s.get('src_ip','')}:{s.get('src_port','')}</td>"
            f"<td>{s.get('dst_ip','')}:{s.get('dst_port','')}</td><td>{s.get('protocol','')}</td>"
            f"<td>{s.get('operation') or '—'}</td><td>{s.get('packet_count', 0)}</td>"
            f"<td>{s.get('byte_count', 0)}</td><td>{s.get('duration_seconds', 0):.2f}</td><td>{last_seen}</td></tr>\n"
        )
    body = f"""
<h2 style="color:var(--accent-green);margin-bottom:20px;">// ACTIVE SESSIONS ({len(sessions)})</h2>
<div class="card">
  <table>
    <thead><tr><th>Session ID</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Operation</th><th>Packets</th><th>Bytes</th><th>Duration(s)</th><th>Last Seen</th></tr></thead>
    <tbody>{rows if rows else '<tr><td colspan="9" style="text-align:center;color:var(--text-secondary);">No active sessions</td></tr>'}</tbody>
  </table>
</div>"""
    return base_page("Sessions", "sessions", body, auth_enabled)


def render_ops_console(
    transport_status: dict,
    session_summary: dict,
    behavior_summary: dict,
    scoring_status: dict,
    auth_enabled: bool = False,
) -> str:
    body = f"""
<h2 style="color:var(--accent-green);margin-bottom:20px;">// OPS CONSOLE</h2>
<div class="card"><div class="card-header">// Transport</div>
<div class="terminal-box">enabled={transport_status.get("enabled")} hmac={transport_status.get("hmac_signing_enabled")} tls_pinning={transport_status.get("tls_pinning_enabled")}
offline_buffer={((transport_status.get("offline_buffer") or {}).get("buffered_event_count", 0))}</div></div>
<div class="card"><div class="card-header">// Sessions</div>
<div class="terminal-box">active_sessions={session_summary.get("active_sessions_count", 0)}
dedup_window_seconds={session_summary.get("dedup_window_seconds", 0)}
suppression_rules={session_summary.get("suppression_rules_count", 0)}</div></div>
<div class="card"><div class="card-header">// Behavior + Scoring</div>
<div class="terminal-box">behavior_active_keys={behavior_summary.get("active_keys", 0)}
behavior_metric_states={len(behavior_summary.get("metric_states", {}))}
scoring_enabled={scoring_status.get("enabled", False)}</div></div>
"""
    return base_page("Ops Console", "ops", body, auth_enabled)
