#!/usr/bin/env bash
set -euo pipefail

# Paths (override with env)
CORE_ROOT="${CORE_ROOT:-/home/axtech/Documents/CyberDragonCore1.0}"
EDGE_ROOT="${EDGE_ROOT:-/home/axtech/Documents/CyberDragonEdge1.0}"
CORE_COMPOSE="${CORE_COMPOSE:-$CORE_ROOT/docker-compose.yml}"
OT_COMPOSE="${OT_COMPOSE:-$EDGE_ROOT/axix-ot-lab/docker-compose.yml}"

POSTGRES_CONTAINER="${POSTGRES_CONTAINER:-ot-lab-postgres}"
EDGE_HEALTH_URL="${EDGE_HEALTH_URL:-http://localhost:8001/api/health}"
CORE_INGEST_HEALTH="${CORE_INGEST_HEALTH:-http://localhost:18088/health}"
CORE_PUBLIC="${CORE_PUBLIC:-http://localhost:18100}"
CORE_AUTH="${CORE_AUTH:-http://localhost:18105/auth/login}"
TENANT="${TENANT_ID:-tenant-demo}"
OFFLINE_DB="${EDGE_OFFLINE_BUFFER_DB:-data/offline_buffer.db}"

pass=0
fail=0

row() {
  local name="$1" ok="$2" detail="${3:-}"
  if [[ "$ok" == "1" ]]; then
    echo "✅ $name${detail:+ ($detail)}"
    pass=$((pass + 1))
  else
    echo "❌ $name${detail:+ ($detail)}"
    fail=$((fail + 1))
  fi
}

# 1 — Edge Postgres (OT lab)
if docker exec "$POSTGRES_CONTAINER" pg_isready -U edge >/dev/null 2>&1; then
  row "Edge postgres healthy ($POSTGRES_CONTAINER)" 1
else
  row "Edge postgres healthy ($POSTGRES_CONTAINER)" 0
fi

# 2 — PLC
if command -v nc >/dev/null 2>&1 && nc -z localhost 5020 >/dev/null 2>&1; then
  row "PLC reachable localhost:5020" 1 "OPEN"
else
  row "PLC reachable localhost:5020" 0
fi

# 3 — Edge dashboard
if curl -fsS "$EDGE_HEALTH_URL" >/dev/null 2>&1; then
  row "Edge dashboard / API health" 1 "$EDGE_HEALTH_URL"
else
  row "Edge dashboard / API health" 0
fi

# 4 — Core ingest
if curl -fsS "$CORE_INGEST_HEALTH" >/dev/null 2>&1; then
  row "Core ingest health" 1 "$CORE_INGEST_HEALTH"
else
  row "Core ingest health" 0
fi

# 5 — Core normalize container not restarting
norm_line=""
if [[ -f "$CORE_COMPOSE" ]]; then
  norm_line=$(docker compose -f "$CORE_COMPOSE" ps cd-core-normalize 2>/dev/null | tail -n +2 || true)
fi
if echo "$norm_line" | grep -qi "running" && ! echo "$norm_line" | grep -qi "restarting"; then
  row "cd-core-normalize container up" 1
else
  # fallback: docker ps by name
  if docker ps --filter "name=cyberdragon-cd-core-normalize" --format '{{.Status}}' 2>/dev/null | grep -qi running \
    && ! docker ps --filter "name=cyberdragon-cd-core-normalize" --format '{{.Status}}' 2>/dev/null | grep -qi restarting; then
    row "cd-core-normalize container up" 1 "docker ps"
  else
    row "cd-core-normalize container up" 0
  fi
fi

# 6 — Recent incident (last 5 minutes) via public API + login
inc_ok=0
token=$(curl -fsS -X POST "$CORE_AUTH" \
  -H 'Content-Type: application/json' \
  -d "{\"tenant_slug\":\"$TENANT\",\"username\":\"analyst\",\"password\":\"StrongPass123!\"}" | python3 -c "import sys,json; print(json.load(sys.stdin).get('access_token',''))" 2>/dev/null || true)
if [[ -n "$token" ]]; then
  inc_json=$(curl -fsS "${CORE_PUBLIC}/v1/incidents?tenant_id=${TENANT}&limit=5" -H "Authorization: Bearer $token" 2>/dev/null || true)
  if echo "$inc_json" | python3 -c "
import json,sys,datetime
from datetime import timezone, timedelta
raw=sys.stdin.read()
if not raw.strip():
    raise SystemExit(1)
data=json.loads(raw)
if not isinstance(data,list) or not data:
    raise SystemExit(1)
cut=datetime.datetime.now(timezone.utc)-timedelta(minutes=5)
for item in data:
    if not isinstance(item,dict):
        continue
    latest=item.get('created_at') or item.get('timestamp') or item.get('first_seen')
    if not latest:
        continue
    s=str(latest)
    if s.endswith('Z'):
        s=s[:-1]+'+00:00'
    dt=datetime.datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt=dt.replace(tzinfo=timezone.utc)
    if dt>=cut:
        raise SystemExit(0)
raise SystemExit(1)
" 2>/dev/null; then
    inc_ok=1
  fi
fi
row "Recent incident in public API (≤5 min)" "$inc_ok"

# 7 — Audit hash chain
if (cd "$EDGE_ROOT" && python3 scripts/verify_audit_hash_chain.py --audit-log "${EDGE_AUDIT_LOG:-logs/audit.jsonl}" 2>/dev/null); then
  row "Edge audit hash chain" 1
else
  row "Edge audit hash chain" 0
fi

# 8 — Offline buffer empty (host repo path)
buf_ok=0
OFFLINE_CHECK_DB="$EDGE_ROOT/$OFFLINE_DB"
if [[ ! -f "$OFFLINE_CHECK_DB" ]]; then
  buf_ok=1
elif command -v sqlite3 >/dev/null 2>&1; then
  cnt=$(sqlite3 "$OFFLINE_CHECK_DB" "select count(*) from buffered_events;" 2>/dev/null || echo 1)
  [[ "$cnt" == "0" ]] && buf_ok=1
else
  if python3 -c "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]).execute('select count(*) from buffered_events').fetchone()[0]; sys.exit(0 if c==0 else 1)" "$OFFLINE_CHECK_DB" 2>/dev/null; then
    buf_ok=1
  fi
fi
row "Offline buffer empty ($OFFLINE_DB)" "$buf_ok"

echo ""
echo "| Metric        | Value |"
echo "|---------------|-------|"
echo "| Pass          | $pass   |"
echo "| Fail          | $fail   |"

if [[ "$fail" -gt 0 ]]; then
  exit 1
fi
exit 0
