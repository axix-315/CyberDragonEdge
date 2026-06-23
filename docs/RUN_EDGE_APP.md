# How to run the CyberDragon Edge app

The Edge app runs the **dashboard** (FastAPI + Uvicorn) and **packet capture** (Scapy) in the background. It needs **PostgreSQL** for storage.

---

## 1. One-time setup

### Virtual environment (recommended)

```bash
cd /home/axtech/Documents/CyberDragon
python3 -m venv .venv
source .venv/bin/activate   # Linux/macOS
# .venv\Scripts\activate   # Windows
pip install -r requirements.txt
```

### Environment variables

Copy the example env and set at least the database URL:

```bash
cp .env.example .env
# Edit .env and set PostgreSQL URL (see below).
```

**PostgreSQL options:**

- **Option A – Docker (easiest)**  
  Start Postgres, then point the app at it:

  ```bash
  docker compose up -d postgres
  ```

  In `.env` set (port **5433** is used on the host):

  ```bash
  EDGE_DATABASE_URL=postgresql://edge:edge_secret@localhost:5433/cyberdragon_edge
  ```

- **Option B – Existing Postgres**  
  Set `EDGE_DATABASE_URL` (or `EDGE_PG_HOST`, `EDGE_PG_PORT`, `EDGE_PG_DBNAME`, `EDGE_PG_USER`, `EDGE_PG_PASSWORD`) to your server.

---

## 2. Run the app

From the **project root**:

```bash
cd /home/axtech/Documents/CyberDragon
source .venv/bin/activate   # if using venv
python edge/main.py
```

You should see logs like:

- `capture_started`
- `dashboard_started` with host/port

Then open in a browser:

- **Dashboard:** http://127.0.0.1:8000  
  (or the host/port you set via `EDGE_DASHBOARD_HOST` / `EDGE_DASHBOARD_PORT`)

---

## 3. Optional settings (in `.env`)

| Variable | Default | Description |
|----------|---------|-------------|
| `EDGE_CAPTURE_INTERFACE` | `eth0` | Network interface for packet capture |
| `EDGE_DASHBOARD_HOST` | `127.0.0.1` | Bind address for the dashboard |
| `EDGE_DASHBOARD_PORT` | `8000` | Dashboard port |
| `EDGE_OUI_FILE` | `data/oui.txt` | Path to OUI file for MAC lookup |
| `EDGE_AUDIT_LOG` | `logs/audit.jsonl` | Audit log path |
| `SECRET_KEY` | (none) | If set, enables JWT auth for the dashboard |
| `EDGE_SUPPRESSION_FILE` | `config/suppression.yaml` | Rule suppression config (default + per-rule dedup windows) |
| `EDGE_ASSET_INVENTORY_FILE` | `config/asset_inventory.yaml` | Optional static inventory hints (role/criticality/model/firmware overrides by IP or MAC) |
| `EDGE_SCORING_FILE` | `config/scoring.yaml` | Confidence/severity scoring profile (boosts, floors, thresholds, escalation map) |

If `SECRET_KEY` is set, create the first admin with:

- `EDGE_ADMIN_USERNAME=admin`
- `EDGE_ADMIN_PASSWORD=your-secure-password`

When **transport to Core** is enabled, you can tune the durable offline queue:

| Variable | Default | Description |
|----------|---------|-------------|
| `EDGE_OFFLINE_BUFFER_DB` | `data/offline_buffer.db` | SQLite path for queued outbound events |
| `EDGE_OFFLINE_BUFFER_MAX_EVENTS` | `5000` | Cap on rows stored in the offline buffer |
| `EDGE_TRANSPORT_HMAC_SECRET` | (none) | If set, each batch POST uses a **canonical JSON body** (sorted keys) and adds `X-Edge-Timestamp` (Unix seconds) plus `X-Edge-Signature: sha256=<hex>`. Core must verify with the same secret; see `edge/transport/signing.py`. |
| `EDGE_PINNED_SERVER_CERT_SHA256` | (none) | Comma-separated SHA256 fingerprints of allowed server certs (64-char hex). Multiple values support cert rotation overlap. |
| `EDGE_CERT_EXPIRY_WARN_DAYS` | `30` | Warn/fail window for certificate expiry checks (`scripts/check_cert_expiry.py`) |
| `EDGE_SERVER_CERT_CURRENT_PATH` | (none) | Current server cert path for pin overlap checks (`scripts/check_tls_pin_overlap.py`) |
| `EDGE_SERVER_CERT_NEXT_PATH` | (none) | Next/rotating server cert path for overlap window checks (`scripts/check_tls_pin_overlap.py`) |

Transport is enabled when `EDGE_TRANSPORT_URL` is set, together with `EDGE_CLIENT_CERT_PATH` and `EDGE_CLIENT_KEY_PATH` (and optionally `EDGE_CA_PATH`). See `edge/transport/config.py` for batch/retry env vars.

---

## 4. Quick test (no capture, DB optional)

If you only want to see that the app starts (and you’re okay with DB errors if Postgres isn’t set up):

```bash
cd /home/axtech/Documents/CyberDragon
source .venv/bin/activate
python edge/main.py
```

If the database URL is missing or wrong, the app will fail at startup with a clear error; fix `EDGE_DATABASE_URL` in `.env` and try again.

---

## 5. Verify offline buffer depth (transport enabled)

When mTLS transport is configured, failed sends are written to the SQLite offline buffer and replayed on the next successful flush. You can confirm depth from the API or the dashboard.

**API (while the app is running):**

```bash
curl -s http://127.0.0.1:8000/api/transport/status | python3 -m json.tool
```

Useful fields:

- `enabled` — transport batcher is active
- `in_memory_buffer_count` — events waiting in RAM for the next flush
- `offline_buffer.buffered_event_count` — durable queue depth on disk
- `offline_buffer.max_events` — configured cap
- `hmac_signing_enabled` — `true` when `EDGE_TRANSPORT_HMAC_SECRET` is set
- `tls_pinning_enabled` — `true` when `EDGE_PINNED_SERVER_CERT_SHA256` is set
- `tls_pinned_fingerprints_count` — number of accepted cert fingerprints (rotation window size)

`/api/health` also includes a `transport` object with the same shape.

**Dashboard:**

- **Home:** http://127.0.0.1:8000/ — stat card **Offline Buffer** and status lines for transport and offline depth
- **Health:** http://127.0.0.1:8000/health — transport state and offline buffer depth

**To see `buffered_event_count` increase:** point `EDGE_TRANSPORT_URL` at an unreachable host (or stop Core), generate protocol traffic so events flow through the pipeline, wait at least one batch interval (`EDGE_BATCH_INTERVAL_SEC`), then hit `/api/transport/status` again. When Core is reachable again, depth should drop as batches are acknowledged.

### Transport ops checks (recommended)

Run these as cron/CI preflight checks when transport is enabled:

```bash
cd /home/axtech/Documents/CyberDragon
source .venv/bin/activate
PYTHONPATH=. python scripts/check_cert_expiry.py
PYTHONPATH=. python scripts/check_tls_pin_overlap.py
PYTHONPATH=. python scripts/check_transport_runtime.py
```

---

## Summary

1. **Install deps:** `pip install -r requirements.txt`
2. **Start Postgres (Docker):** `docker compose up -d postgres`
3. **Configure:** set `EDGE_DATABASE_URL` in `.env` (e.g. `...@localhost:5433/cyberdragon_edge`)
4. **Run:** `python edge/main.py`
5. **Open:** http://127.0.0.1:8000
6. **Optional:** run `scripts/simulate_metadata_traffic.py` with `EDGE_CAPTURE_INTERFACE=lo` to see IT/IIoT events.
7. **Optional (transport):** set transport env vars, then check `/api/transport/status` or the home/health pages for offline buffer depth (see section 5).
8. **Behavior anomaly test (optional):**
   `sudo PYTHONPATH=. .venv/bin/python scripts/send_behavior_burst_traffic.py`
   then open `/security-events` and look for `HIGH_POLLING_RATE_ANOMALY`.
9. **Audit/compliance checks (optional):**
   `PYTHONPATH=. python scripts/verify_audit_hash_chain.py` and
   `PYTHONPATH=. python scripts/generate_compliance_report.py`.
10. **Transport E2E validation (optional, Core-connected env):**
   `PYTHONPATH=. python scripts/transport_e2e_validate.py --require-hmac --require-tls-pinning`
   (see `docs/TRANSPORT_E2E_VALIDATION.md` for outage/recovery proof flow).
11. **Edge automation workflows (optional):**
   `PYTHONPATH=. python scripts/run_regular_edge_automation.py`
   and see `docs/EDGE_AUTOMATION_WORKFLOWS.md`.