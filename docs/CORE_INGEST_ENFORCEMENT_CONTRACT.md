# Core Ingest Enforcement Contract (Edge → Core)

Authoritative Phase 3 schema and verification rules live in the Core repo:

`CyberDragonCore1.0/docs/CORE_INGEST_ENFORCEMENT_CONTRACT.md`

Edge implementation:

- `edge/transport/client.py` — HTTP POST, headers, optional mTLS
- `edge/transport/signing.py` — canonical JSON + HMAC message
- `edge/transport/ingest_verify.py` — optional local verification helper (legacy header style)
