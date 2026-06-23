# Transport End-to-End Validation (Core-connected)

This validates the full Edge transport path in a Core-connected environment:
- mTLS client auth
- HMAC request signing
- TLS pinning
- Offline buffer replay after connectivity recovery

## Prerequisites

- Edge running with transport enabled (`EDGE_TRANSPORT_URL`, client cert/key, optional CA).
- Core ingest endpoint reachable.
- Optional auth credentials if dashboard auth is enabled.
- `EDGE_TRANSPORT_HMAC_SECRET` set for HMAC check.
- `EDGE_PINNED_SERVER_CERT_SHA256` set for TLS pinning check.

## Step 1: Baseline snapshot

```bash
cd /home/axtech/Documents/CyberDragon
source .venv/bin/activate
PYTHONPATH=. python scripts/transport_e2e_validate.py \
  --base-url http://127.0.0.1:8000 \
  --require-hmac \
  --require-tls-pinning \
  --snapshot-out data/transport_baseline.json
```

If auth is enabled:

```bash
PYTHONPATH=. python scripts/transport_e2e_validate.py \
  --base-url http://127.0.0.1:8000 \
  --auth-username "$EDGE_ADMIN_USERNAME" \
  --auth-password "$EDGE_ADMIN_PASSWORD" \
  --require-hmac \
  --require-tls-pinning \
  --snapshot-out data/transport_baseline.json
```

## Step 2: Outage accumulation proof

1. Temporarily make Core unreachable (or set transport URL to an unreachable host).
2. Generate traffic (for example `scripts/send_test_traffic.py`) so events are produced.
3. Validate buffer growth:

```bash
PYTHONPATH=. python scripts/transport_e2e_validate.py \
  --base-url http://127.0.0.1:8000 \
  --compare-snapshot-in data/transport_baseline.json \
  --expect-buffer-trend increase \
  --snapshot-out data/transport_outage.json
```

## Step 3: Recovery replay proof

1. Restore Core connectivity.
2. Wait one or more batch intervals.
3. Validate buffer drain/replay:

```bash
PYTHONPATH=. python scripts/transport_e2e_validate.py \
  --base-url http://127.0.0.1:8000 \
  --compare-snapshot-in data/transport_outage.json \
  --expect-buffer-trend decrease \
  --snapshot-out data/transport_recovery.json
```

## Evidence artifacts

- `data/transport_baseline.json`
- `data/transport_outage.json`
- `data/transport_recovery.json`

These JSON files can be attached to operational change tickets and validation reports.
