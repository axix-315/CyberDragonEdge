# CyberDragon Edge Implementation Checklist

Tracking status against planned architecture. This file is the single checklist: layer status (L1–L10), cross-cutting work already delivered (config, reliability, observability), and what remains.

Legend:
- `DONE` - Implemented on the current runtime path (`edge/main.py` and dependencies)
- `PARTIAL` - Implemented in a limited or starter form
- `PENDING` - Not implemented yet

---

## Plan alignment (summary)

| Planned theme | In this repo today |
|-----------------|-------------------|
| Deep OT parsers (Modbus/DNP3/OPC-UA) + metadata path | `DONE` core OT parsers; `PARTIAL` IT/IIoT metadata breadth |
| Sessions → rules → behavior → `SecurityEvent` → DB | `DONE` in-memory pipeline + persistence |
| Zones + YAML + policies | `DONE` file + env path + policy eval; `PARTIAL` operator tooling beyond validation |
| Transport mTLS + batching + offline queue + replay + HMAC | `DONE` (Core-side verify + replay policy is product-specific) |
| Dashboard + JSON APIs for ops | `DONE` assets/events/security-events/health + rules/behavior/transport status |
| Startup checks + smoke verification | `DONE` |
| Cert rotation, rich rules, asset depth, severity matrix, audit chain | `PARTIAL` (config-driven scoring profile added; telemetry calibration and audit-chain pending) |

---

## Cross-cutting configuration and reliability

- `DONE` Behavior thresholds from environment: `EDGE_BEHAVIOR_MIN_SAMPLES`, `EDGE_BEHAVIOR_Z_THRESHOLD` (`EdgeConfig`, applied in `edge/main.py` to `SessionSink.behavior_engine`)
- `DONE` Zone configuration path from environment: `EDGE_ZONES_FILE` (default `config/zones.yaml`); `load_zone_config` uses YAML when present and built-in defaults when the file is missing
- `DONE` Startup validation before capture: PostgreSQL reachability, `config/rules` present, zone config load + `validate_zone_config` (`edge/main.py`)
- `DONE` Smoke test entrypoint: `python scripts/smoke_test.py` (DB, rules, zones, prints behavior thresholds from config)
- `PARTIAL` Broader “config lifecycle” (versioning, UI editors, deployment playbooks) not in-repo

---

## L1 - Packet Capture Layer

- `DONE` Passive capture pipeline (Scapy) in runtime path
- `DONE` OT traffic capture integrated (Modbus, DNP3, OPC-UA)
- `PARTIAL` Port-based filtering and metadata coverage (metadata path optional on import)
- `PENDING` AF_PACKET zero-copy path
- `PENDING` Hardware timestamping path

## L2 - Protocol Parsing Engine

- `DONE` Modbus deep parsing (function code, operation, register mapping, exception code, Modbus-style register hints)
- `DONE` DNP3 parsing (function code plus object group/variation extraction)
- `DONE` OPC-UA deeper parsing via `cyberdragon_edge` parser integration (message types, anonymous hint)
- `PARTIAL` Metadata protocol parsing support (`cyberdragon_edge.metadata_parsers` when available)
- `PARTIAL` EtherNet/IP, IEC-104, S7, BACnet, PROFINET parser scaffolds added via passive port-signature parsers (`edge/parsers/expansion.py`) with synthetic fixture tests

## L3 - Session Aggregation Engine

- `DONE` In-memory session aggregator
- `DONE` Session snapshot model (id, counters, duration, extracted fields)
- `DONE` Idle expiration logic
- `DONE` Session visibility API/UI (`/api/sessions`, `/sessions`) backed by live session sink status
- `DONE` Persistent session store/table (`sessions` migration + `PostgresSessionSink` wired in runtime path)

## L4 - Asset Intelligence Engine

- `DONE` Fingerprinting store (IP, MAC, vendor, protocols, first/last seen)
- `PARTIAL` Role inference depth improved (destination/source heuristics with confidence and role profile enrichment in fingerprint pipeline)
- `PARTIAL` Asset criticality model wired (role-based criticality used in detection evidence and severity scoring)
- `PARTIAL` Firmware/model hint delta detection events (audit events emitted on profile changes)
- `DONE` Enriched asset intelligence fields persisted in Postgres (`assets` schema migration + store read/write) and exposed in assets UI/API
- `PARTIAL` Multi-signal classifier v1 (session + endpoint observation signals for PLC/RTU/SCADA/HMI/ENG_WORKSTATION), plus static inventory-hint overrides (`config/asset_inventory.yaml`)
- `DONE` Inventory governance schema and lifecycle enforcement expanded (`owner`, `reviewer`, `lifecycle_state`) in `edge/asset/inventory.py`
- `DONE` History-driven confidence refinement added (role stability increases confidence over successive observations with capped boost)

## L5 - Zone & Trust Mapping Engine

- `DONE` Zone models and CIDR mapper
- `DONE` Policy evaluator (allowed, blocked, unauthorized flows)
- `DONE` Cross-zone rule path (`CROSS_ZONE_IT_TO_OT_CORE`)
- `DONE` External zone file + env-driven path + safe default when file missing (see cross-cutting above)
- `PARTIAL` Full operator lifecycle (change approval, drift detection, UI) outside current scope
- `PENDING` External zone tooling (generators, CI schema gates) if desired beyond `validate_zone_config`

## L6 - Detection Rule Engine

- `DONE` Rule engine integrated in runtime flow (`SessionSink`)
- `DONE` YAML rule loading from `config/rules`
- `DONE` Multi-file rule merge
- `DONE` Rule hot-reload on file change
- `DONE` Initial deterministic rules:
  - `MODBUS_WRITE_TO_PLC`
  - `CROSS_ZONE_IT_TO_OT_CORE`
- `PARTIAL` Expanded ICS rule set started and tuned v1 (protocol and zone high-value pack in YAML: Modbus, DNP3, OPC-UA, blocked-flow catch-all; broad blocked-flow alerts lowered to reduce duplicate severity)
- `PARTIAL` Continued coverage/tuning v2 (additional IOT→OT_CORE protocol rules and tuned OPC-UA blocked-flow policy rule)
- `PARTIAL` Continued coverage/tuning v3 added (`MODBUS_WRITE_OT_DMZ_TO_OT_CORE`, `DNP3_BLOCKED_TO_OT_CORE_TUNED`, `OPCUA_IOT_TO_OT_CORE`) plus suppression profile tuning for blocked-flow companion alerts
- `DONE` Scenario-pack expansion v4 added (IT→OT_DMZ and OT_DMZ→OT_CORE suspicious path coverage + IOT write-path checks)
- `DONE` Rule-family false-positive budget profile added (`config/fp_budgets.yaml`, `edge/detection/fp_budget.py`)
- `DONE` Suppression retuning automation script added (`scripts/retune_suppression_profile.py`)

## L7 - Baseline & Behavior Engine

- `DONE` EWMA baseline implementation
- `DONE` Deviation scoring (z-score) against previous baseline state
- `DONE` Behavior anomaly rule: `HIGH_POLLING_RATE_ANOMALY`
- `DONE` Tunable thresholds via environment (see cross-cutting)
- `DONE` Multi-metric behavior baseline added (packet-size, write-ratio, function-code proxy, burst packets) with additional anomaly rules

## L8 - Event Classification Engine

- `DONE` Normalized `SecurityEvent` model
- `DONE` Event classifier and scorer pipeline
- `DONE` Security event persistence (`security_events` table + migration)
- `DONE` Event type mapping for command, zone, and anomaly classes
- `PARTIAL` Confidence strategy now profile-driven via `config/scoring.yaml` (`EDGE_SCORING_FILE`) for base clamps and boosts (role confidence + zone/tags/criticality)
- `DONE` Telemetry calibration workflow tooling added: report generator (`scripts/scoring_calibration_report.py`), acceptance gate (`scripts/scoring_acceptance_check.py`), tuning advisor (`scripts/scoring_tuning_advisor.py`), and guide (`docs/SCORING_CALIBRATION.md`)
- `PARTIAL` Long-horizon loop automation scripts added (`scripts/append_scoring_labels_from_events.py`, `scripts/run_scoring_calibration_cycle.py`, `scripts/run_regular_edge_automation.py`) while production telemetry cadence remains operational work

## L9 - Severity Scoring Engine

- `DONE` Initial severity scoring logic integrated
- `PARTIAL` Scoring matrix now profile-driven via `config/scoring.yaml` (`EDGE_SCORING_FILE`) including zone-violation floor, criticality escalation map, and confidence thresholds
- `DONE` Rule-level acceptance criteria profile (defaults + strict per-rule overrides) added in `config/scoring_acceptance.yaml` and validated via acceptance gate
- `PENDING` Full telemetry-calibrated severity matrix rollout and validation in production

## L10 - Secure Communication Module

- `PARTIAL` Transport to Core: HTTPS JSON batch POST with mTLS client certificates, retries, batch sizing from env (`edge/transport`)
- `DONE` Outbound batch HMAC-SHA256: optional `EDGE_TRANSPORT_HMAC_SECRET`; canonical JSON body + `X-Edge-Timestamp` + `X-Edge-Signature: sha256=<hex>` (`edge/transport/signing.py`, `MtlsTransportClient`); verification contract documented in module docstring for Core
- `DONE` Offline SQLite-backed durable buffer for failed sends (`OfflineEventBuffer`, env-tuned max/path)
- `DONE` Replay of buffered events on successful flush before live in-memory batch
- `DONE` Offline buffer, in-memory counts, and `hmac_signing_enabled` via `EventBatcher.status()` and dashboard/API (`/api/transport/status`, `/api/health` transport block)
- `DONE` TLS certificate pinning with rotation overlap support: `EDGE_PINNED_SERVER_CERT_SHA256` accepts multiple SHA256 fingerprints (comma-separated) and transport accepts any configured fingerprint
- `PARTIAL` Core ingest verification helper added (timestamp skew + replay guard + signature verification module/tests), integration in Core service still pending
- `DONE` Core ingest integration package added for handoff: enforcement contract (`docs/CORE_INGEST_ENFORCEMENT_CONTRACT.md`) + reproducible verification vectors (`data/ingest_verify_vectors.json`) + expanded verifier tests
- `DONE` Rotation workflow operations automation scripts delivered (`scripts/check_cert_expiry.py`, `scripts/check_tls_pin_overlap.py`, `scripts/check_transport_runtime.py`) with runbook wiring (`docs/OPS_CERT_ROTATION_RUNBOOK.md`)

## UI / API visibility

- `DONE` Security events dashboard page (`/security-events`)
- `DONE` Security events API (`/api/security-events`)
- `DONE` Events, assets, and health pages
- `DONE` Assets intelligence API (`/api/assets`) and assets-table intelligence columns (role, criticality, confidence, model, firmware)
- `DONE` Rules status API (`/api/rules/status`)
- `DONE` Behavior status API (`/api/behavior/status`)
- `DONE` Scoring profile status API (`/api/scoring/status`) showing active confidence/severity profile values from runtime
- `DONE` Transport status API (`/api/transport/status`, includes `hmac_signing_enabled`, `tls_pinning_enabled`, and pin count when batcher is wired)
- `DONE` Health JSON includes DB plus transport snapshot (`/api/health`)
- `DONE` Session visibility endpoints (`/api/sessions`, `/sessions`)
- `DONE` Offline buffer depth and transport line on dashboard home and health HTML
- `DONE` Dedicated ops console page (`/ops`) with transport/session/behavior/scoring summary
- `DONE` Session analytics API (`/api/sessions/analytics`) with filters, trends, and drilldown summaries

## Detection noise control

- `DONE` Session plus rule dedup window in `SessionSink`
- `DONE` Configurable suppression windows loaded from YAML (`config/suppression.yaml`) with per-rule overrides (`EDGE_SUPPRESSION_FILE`)
- `PARTIAL` Basic anti-noise controls (still primarily time-window based)
- `PENDING` Advanced tuning profiles per asset/zone and adaptive suppression logic

## Audit / compliance

- `DONE` Append-only JSON audit logging (`edge/audit`) now emits tamper-evident chain fields (`prev_hash`, `entry_hash`) for each new entry
- `DONE` Tamper-evident hash chain verification flow (`edge/audit/hashchain.py`, `scripts/verify_audit_hash_chain.py`)
- `DONE` Compliance mapping/export layer (`edge/audit/compliance.py`, `scripts/generate_compliance_report.py`, `config/compliance_controls.yaml`)

## Test and simulation helpers (supporting the plan, not a separate layer)

- `DONE` `scripts/smoke_test.py` — subsystem smoke check
- `DONE` `scripts/send_behavior_burst_traffic.py` — Modbus burst for behavior testing
- `DONE` `scripts/send_test_traffic.py`, `scripts/simulate_metadata_traffic.py` (as present in repo)
- `DONE` `scripts/scoring_calibration_report.py` — per-rule telemetry metrics for L8/L9 calibration
- `DONE` `scripts/scoring_acceptance_check.py` — acceptance threshold gate for labeled scoring outcomes
- `DONE` `scripts/scoring_tuning_advisor.py` — failed-metric-to-knob recommendations for scoring/suppression tuning
- `DONE` Cert helper `scripts/gen_test_certs.sh` for local mTLS experiments

## Latest validation snapshot (2026-04-17)

- `DONE` Smoke validation on current env: DB connectivity OK, 12 rules loaded, 4 zones loaded, behavior thresholds picked from env (`min_samples=8`, `z=3.0`)
- `DONE` Auth-protected API validation completed with login cookie flow (`/auth/login` + cookie-backed requests)
- `DONE` Runtime scoring profile validated via `/api/scoring/status` (`enabled=true`) with expected confidence and severity profile values from `config/scoring.yaml`
- `DONE` Live session validation via `/api/sessions` after traffic replay (`active_sessions_count=5`) with MODBUS/DNP3/OPCUA sessions visible
- `DONE` Security event pipeline validation via `/api/security-events`, including live `MODBUS_WRITE_TO_PLC` with CRITICAL severity and role/criticality/confidence evidence
- `PARTIAL` Transport runtime remains disabled in this validation run (`/api/transport/status.enabled=false`), so mTLS/HMAC/offline buffer behavior was not exercised end-to-end in this session; E2E validation tooling/runbook added (`scripts/transport_e2e_validate.py`, `docs/TRANSPORT_E2E_VALIDATION.md`)

---

## Suggested next implementation order

1. `PARTIAL` Run ongoing L9/L8 calibration loop in environment: automation scripts are added (`append_scoring_labels_from_events`, `run_scoring_calibration_cycle`, `run_regular_edge_automation`); production cadence/telemetry volume still operational work
2. `DONE` L6 scenario-pack expansion and FP-budget/suppression-retune tooling delivered in Edge runtime
3. `DONE` L4 workflow tooling delivered: owner/reviewer lifecycle enforcement, review-due reporting, and drift-ticket artifact generation
4. `PENDING` Core ingest enforcement implementation in Core runtime using the provided contract/vectors
5. `DONE` L10 ops hardening: certificate expiry/rotation/runtime monitoring automation added with operational scripts and runbook guidance
6. `DONE` Compliance hardening: tamper-evident audit hash-chain verification command + compliance export mapping/report layer
7. `PARTIAL` Transport end-to-end validation tooling and runbook added; still requires execution in a live Core-connected environment (mTLS + HMAC + TLS pinning + offline buffer replay path)
