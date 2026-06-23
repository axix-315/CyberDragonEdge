# TLS Certificate Rotation Runbook (Edge Transport)

This runbook covers safe mTLS server certificate rotation while Edge pinning is enabled.

## Preconditions

- Edge transport uses `EDGE_PINNED_SERVER_CERT_SHA256`.
- New server certificate is issued and deployed to Core in staging first.
- Monitoring is available for `/api/transport/status` and transport send failures.

## Rotation Steps

1. **Extract fingerprints**
   - Compute SHA256 fingerprint (DER) for old and new server certs.
2. **Prepare overlap window**
   - Set `EDGE_PINNED_SERVER_CERT_SHA256` to `old,new` (comma-separated).
3. **Roll out Edge config**
   - Deploy updated env to Edge collectors.
   - Restart/reload collectors.
4. **Verify healthy state**
   - Check `/api/transport/status`:
     - `tls_pinning_enabled=true`
     - `tls_pinned_fingerprints_count=2`
   - Ensure no sustained `TransportError` spikes.
5. **Cut Core to new cert only**
   - Remove old cert from Core endpoint.
6. **Finalize**
   - Remove old pin from Edge config (set to `new` only).
   - Verify `tls_pinned_fingerprints_count=1`.

## Monitoring and Alerting

- Alert on repeated transport send failures over 5m.
- Alert when `tls_pinning_enabled=false` unexpectedly.
- Track queue growth (`offline_buffer.buffered_event_count`) during rotation.
- Automate expiry and pin overlap checks as preflight/cron gates:
  - `PYTHONPATH=. .venv/bin/python scripts/check_cert_expiry.py`
  - `PYTHONPATH=. .venv/bin/python scripts/check_tls_pin_overlap.py`
  - `PYTHONPATH=. .venv/bin/python scripts/check_transport_runtime.py`

## Ops automation environment variables

- `EDGE_CERT_EXPIRY_WARN_DAYS` (default: `30`) - warning window for cert expiry checks.
- `EDGE_SERVER_CERT_CURRENT_PATH` - current Core server certificate path (PEM) for pin verification.
- `EDGE_SERVER_CERT_NEXT_PATH` - next/rotating Core server certificate path (PEM) for overlap window verification.

## Rollback

- Re-add old fingerprint to `EDGE_PINNED_SERVER_CERT_SHA256` and redeploy.
- Confirm transport recovers and buffer drains.
