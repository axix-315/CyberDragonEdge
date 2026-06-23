from __future__ import annotations

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from edge.dashboard.app import create_dashboard
from edge.eventing.classifier import EventClassifier
from edge.eventing.profile import ConfidenceProfile, SeverityProfile
from edge.eventing.scorer import SeverityScorer
from edge.fingerprint.models import Asset
from edge.fingerprint.store import InMemoryAssetStore


def _store_with_assets() -> InMemoryAssetStore:
    store = InMemoryAssetStore()
    ts = datetime.now(timezone.utc)
    store.add_or_update(
        Asset("192.168.1.10", "00:50:C2:00:00:01", "Schneider",
              frozenset({"MODBUS"}), ts, ts)
    )
    store.add_or_update(
        Asset("192.168.1.20", None, None, frozenset({"DNP3", "OPCUA"}), ts, ts)
    )
    return store


class _StatusSink:
    def status(self) -> dict[str, object]:
        return {
            "rule_engine": {
                "loaded_rule_ids": ["RULE_A", "RULE_B"],
                "rule_count": 2,
                "last_reload_at": "2026-03-10T12:00:00+00:00",
            },
            "behavior_engine": {
                "active_keys": 1,
                "min_samples": 3,
                "z_threshold": 1.0,
                "states": {"a|b|MODBUS": {"sample_count": 4}},
            },
        }


class _BatcherStatus:
    def status(self) -> dict[str, object]:
        return {
            "in_memory_buffer_count": 2,
            "offline_buffer": {
                "db_path": "/tmp/offline-buffer.db",
                "buffered_event_count": 7,
                "max_events": 5000,
            },
            "hmac_signing_enabled": True,
            "tls_pinning_enabled": True,
            "tls_pinned_fingerprints_count": 2,
            "batches_sent": 3,
            "next_batch_seq": 4,
            "edge_id": "00000000-0000-4000-8000-00000000ab12",
        }


class _SessionStatusSink:
    def status(self) -> dict[str, object]:
        return {
            "active_sessions_count": 1,
            "active_sessions": [
                {
                    "session_id": "sess-1",
                    "src_ip": "10.0.0.1",
                    "dst_ip": "10.0.0.2",
                    "src_port": 40000,
                    "dst_port": 502,
                    "protocol": "MODBUS",
                    "operation": "WRITE",
                    "packet_count": 3,
                    "byte_count": 120,
                    "duration_seconds": 2.5,
                    "last_seen": "2026-01-01T00:00:00+00:00",
                }
            ],
        }


class _ScoringStatusSink:
    event_classifier = EventClassifier(
        confidence_profile=ConfidenceProfile(
            base_min=0.1,
            base_max=0.99,
            zone_violation_boost=0.05,
            tagged_risk_boost=0.03,
            critical_asset_boost=0.04,
            boosted_tags=("write",),
        )
    )
    severity_scorer = SeverityScorer(
        severity_profile=SeverityProfile(
            zone_violation_floor="HIGH",
            confidence_promote_threshold=0.95,
            confidence_demote_threshold=0.5,
            criticality_escalation={"MEDIUM": "HIGH", "HIGH": "CRITICAL"},
        )
    )


def test_home_page_returns_html() -> None:
    store = _store_with_assets()
    app = create_dashboard(asset_store=store, pg_config=None)
    client = TestClient(app)
    resp = client.get("/")
    assert resp.status_code == 200
    assert "CYBER" in resp.text and "DRAGON" in resp.text
    assert "PASSIVE MODE" in resp.text
    assert "Total Assets" in resp.text


def test_home_page_shows_offline_buffer_depth() -> None:
    store = _store_with_assets()
    app = create_dashboard(asset_store=store, pg_config=None, batcher=_BatcherStatus())
    client = TestClient(app)
    resp = client.get("/")
    assert resp.status_code == 200
    assert "Offline Buffer" in resp.text
    assert "7" in resp.text


def test_assets_page_shows_assets() -> None:
    store = _store_with_assets()
    app = create_dashboard(asset_store=store, pg_config=None)
    client = TestClient(app)
    resp = client.get("/assets")
    assert resp.status_code == 200
    assert "192.168.1.10" in resp.text
    assert "Schneider" in resp.text
    assert "MODBUS" in resp.text
    assert "DNP3" in resp.text
    assert "Role" in resp.text
    assert "Criticality" in resp.text


def test_events_page_loads() -> None:
    store = InMemoryAssetStore()
    app = create_dashboard(asset_store=store, pg_config=None)
    client = TestClient(app)
    resp = client.get("/events")
    assert resp.status_code == 200
    assert "EVENTS" in resp.text


def test_sessions_page_loads() -> None:
    store = InMemoryAssetStore()
    app = create_dashboard(asset_store=store, pg_config=None, session_sink=_SessionStatusSink())
    client = TestClient(app)
    resp = client.get("/sessions")
    assert resp.status_code == 200
    assert "ACTIVE SESSIONS" in resp.text
    assert "sess-1" in resp.text


def test_security_events_page_loads() -> None:
    store = InMemoryAssetStore()
    app = create_dashboard(asset_store=store, pg_config=None)
    client = TestClient(app)
    resp = client.get("/security-events")
    assert resp.status_code == 200
    assert "SECURITY EVENTS" in resp.text


def test_api_security_events_json() -> None:
    store = InMemoryAssetStore()
    app = create_dashboard(asset_store=store, pg_config=None)
    client = TestClient(app)
    resp = client.get("/api/security-events")
    assert resp.status_code == 200
    data = resp.json()
    assert "items" in data
    assert "count" in data


def test_api_assets_json() -> None:
    store = _store_with_assets()
    app = create_dashboard(asset_store=store, pg_config=None)
    client = TestClient(app)
    resp = client.get("/api/assets?limit=5&offset=0")
    assert resp.status_code == 200
    data = resp.json()
    assert data["count"] >= 1
    assert data["total"] >= 1
    assert "items" in data
    first = data["items"][0]
    assert "inferred_role" in first
    assert "criticality" in first
    assert "role_confidence" in first


def test_api_rules_status_json() -> None:
    store = InMemoryAssetStore()
    app = create_dashboard(asset_store=store, pg_config=None, session_sink=_StatusSink())
    client = TestClient(app)
    resp = client.get("/api/rules/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["rule_count"] == 2
    assert "RULE_A" in data["loaded_rule_ids"]


def test_api_behavior_status_json() -> None:
    store = InMemoryAssetStore()
    app = create_dashboard(asset_store=store, pg_config=None, session_sink=_StatusSink())
    client = TestClient(app)
    resp = client.get("/api/behavior/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["active_keys"] == 1
    assert data["min_samples"] == 3


def test_api_sessions_json() -> None:
    store = InMemoryAssetStore()
    app = create_dashboard(asset_store=store, pg_config=None, session_sink=_SessionStatusSink())
    client = TestClient(app)
    resp = client.get("/api/sessions?limit=5")
    assert resp.status_code == 200
    data = resp.json()
    assert data["count"] == 1
    assert data["active_sessions_count"] == 1
    assert data["items"][0]["session_id"] == "sess-1"


def test_health_page_loads() -> None:
    store = InMemoryAssetStore()
    app = create_dashboard(asset_store=store, pg_config=None, batcher=_BatcherStatus())
    client = TestClient(app)
    resp = client.get("/health/ui")
    assert resp.status_code == 200
    assert "Offline buffer depth" in resp.text
    assert "7" in resp.text


def test_liveness_probe_json() -> None:
    store = InMemoryAssetStore()
    app = create_dashboard(asset_store=store, pg_config=None, batcher=_BatcherStatus())
    client = TestClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] in ("ok", "degraded")
    assert data["service"] == "edge-agent"


def test_api_health_json() -> None:
    store = InMemoryAssetStore()
    app = create_dashboard(asset_store=store, pg_config=None, batcher=_BatcherStatus())
    client = TestClient(app)
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert "status" in data
    assert "db" in data
    assert data["transport"]["offline_buffer"]["buffered_event_count"] == 7
    assert data["transport"]["hmac_signing_enabled"] is True
    assert data["transport"]["tls_pinning_enabled"] is True
    assert data["transport"]["batches_sent"] == 3
    assert data["transport"]["next_batch_seq"] == 4
    assert data["transport"]["edge_id"] == "00000000-0000-4000-8000-00000000ab12"


def test_api_transport_status_json() -> None:
    store = InMemoryAssetStore()
    app = create_dashboard(asset_store=store, pg_config=None, batcher=_BatcherStatus())
    client = TestClient(app)
    resp = client.get("/api/transport/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["enabled"] is True
    assert data["in_memory_buffer_count"] == 2
    assert data["offline_buffer"]["buffered_event_count"] == 7
    assert data["hmac_signing_enabled"] is True
    assert data["tls_pinned_fingerprints_count"] == 2
    assert data["batches_sent"] == 3
    assert data["next_batch_seq"] == 4
    assert data["edge_id"] == "00000000-0000-4000-8000-00000000ab12"


def test_api_scoring_status_json() -> None:
    store = InMemoryAssetStore()
    app = create_dashboard(asset_store=store, pg_config=None, session_sink=_ScoringStatusSink())
    client = TestClient(app)
    resp = client.get("/api/scoring/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["enabled"] is True
    assert data["confidence_profile"]["zone_violation_boost"] == 0.05
    assert data["confidence_profile"]["boosted_tags"] == ["write"]
    assert data["severity_profile"]["zone_violation_floor"] == "HIGH"


def test_ops_page_loads() -> None:
    store = InMemoryAssetStore()
    app = create_dashboard(asset_store=store, pg_config=None, session_sink=_SessionStatusSink(), batcher=_BatcherStatus())
    client = TestClient(app)
    resp = client.get("/ops")
    assert resp.status_code == 200
    assert "OPS CONSOLE" in resp.text


def test_api_sessions_analytics_json() -> None:
    store = InMemoryAssetStore()
    app = create_dashboard(asset_store=store, pg_config=None, session_sink=_SessionStatusSink())
    client = TestClient(app)
    resp = client.get("/api/sessions/analytics?protocol=MODBUS")
    assert resp.status_code == 200
    data = resp.json()
    assert data["count"] == 1
    assert data["trend"]["total_packets"] == 3
