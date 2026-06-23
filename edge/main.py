#!/usr/bin/env python3
"""
CyberDragon Edge Collector – main entry point.

Wires: Capture → Parsers → (FingerprintEngine + optional Transport) → PostgreSQL
Runs: dashboard on 127.0.0.1, capture in background thread.
"""
from __future__ import annotations

import os
import signal
import sys
import threading
import time
from pathlib import Path

_project_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_project_root))

try:
    from dotenv import load_dotenv
    load_dotenv(_project_root / ".env")
except ImportError:
    pass

import logging

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
)

from edge.audit.logger import create_audit_logger
from edge.capture.metadata_composite_sink import MetadataCompositeSink
from edge.capture.factory import create_capture
from edge.asset.inventory import load_asset_inventory
from edge.config import EdgeConfig
from edge.dashboard.app import create_dashboard
from edge.fingerprint.engine import FingerprintEngine
from edge.fingerprint.oui import OuiResolver
from edge.parsers.dnp3 import Dnp3TcpParser
from edge.parsers.interfaces import ParsingPacketSink
from edge.parsers.modbus import ModbusTcpParser
from edge.parsers.multi_sink import MultiEventSink
from edge.parsers.opcua import OpcUaTcpParser
from edge.parsers.expansion import create_expansion_parsers
from edge.detection.suppression import load_suppression_config
from edge.eventing.classifier import EventClassifier
from edge.eventing.profile import load_scoring_profile
from edge.eventing.scorer import SeverityScorer
from edge.session.sink import SessionSink
from edge.storage.config import PostgresConfig
from edge.storage.event_sink import PostgresEventSink
from edge.storage.metadata_event_sink import PostgresMetadataEventSink
from edge.storage.postgres_store import PostgresAssetStore
from edge.storage.security_event_sink import PostgresSecurityEventSink
from edge.storage.session_sink import PostgresSessionSink
from edge.transport.client import MtlsTransportClient, TransportError
from edge.transport.config import TransportConfig
from edge.transport.event_batcher import EventBatcher, validate_transport_certificates
from edge.transport.offline_buffer import OfflineEventBuffer
from edge.zone.loader import load_zone_config, validate_zone_config

try:
    from cyberdragon_edge.metadata_parsers import create_default_dispatcher
    _METADATA_AVAILABLE = True
except ImportError:
    _METADATA_AVAILABLE = False


def _build_pipeline(
    edge_cfg: EdgeConfig,
    pg_config: PostgresConfig,
    audit_logger: object,
) -> tuple:
    """Construct the full capture-to-store pipeline. Returns (capture, store, batcher|None)."""
    store = PostgresAssetStore(pg_config)
    store.ensure_schema()

    oui_resolver = OuiResolver.from_path(edge_cfg.oui_file_path)
    inventory = load_asset_inventory(edge_cfg.asset_inventory_file_path)
    fingerprint_engine = FingerprintEngine(store=store, oui_resolver=oui_resolver, inventory=inventory)
    if hasattr(fingerprint_engine, "audit_logger"):
        fingerprint_engine.audit_logger = audit_logger

    event_db_sink = PostgresEventSink(pg_config)
    security_event_sink = PostgresSecurityEventSink(pg_config)
    session_db_sink = PostgresSessionSink(pg_config)
    zone_config = load_zone_config(edge_cfg.zones_file_path)
    suppression_config = load_suppression_config(edge_cfg.suppression_file_path)
    scoring_profile = load_scoring_profile(edge_cfg.scoring_file_path)
    session_sink = SessionSink(
        security_event_sink=security_event_sink,
        session_store_sink=session_db_sink,
        zone_config=zone_config,
        suppression_config=suppression_config,
        event_classifier=EventClassifier(confidence_profile=scoring_profile.confidence),
        severity_scorer=SeverityScorer(severity_profile=scoring_profile.severity),
    )
    session_sink.behavior_engine.min_samples = edge_cfg.behavior_min_samples
    session_sink.behavior_engine.z_threshold = edge_cfg.behavior_z_threshold
    sinks: list = [fingerprint_engine, event_db_sink, session_sink]
    batcher = None
    transport_cfg = TransportConfig.load()
    if transport_cfg:
        validate_transport_certificates(transport_cfg)
        client = MtlsTransportClient(transport_cfg)
        offline_buffer = OfflineEventBuffer(
            db_path=transport_cfg.offline_buffer_db_path,
            max_events=transport_cfg.offline_buffer_max_events,
        )
        batcher = EventBatcher(client, transport_cfg, offline_buffer=offline_buffer)
        sinks.append(batcher)

    event_sink = MultiEventSink(sinks) if len(sinks) > 1 else sinks[0]

    parsers = [ModbusTcpParser(), Dnp3TcpParser(), OpcUaTcpParser(), *create_expansion_parsers()]
    parsing_sink = ParsingPacketSink(parsers=parsers, event_sink=event_sink)

    if _METADATA_AVAILABLE:
        metadata_dispatcher = create_default_dispatcher()
        metadata_event_sink = PostgresMetadataEventSink(pg_config)
        sink = MetadataCompositeSink(
            parsing_sink=parsing_sink,
            metadata_dispatcher=metadata_dispatcher,
            metadata_event_sink=metadata_event_sink,
            fingerprint_engine=fingerprint_engine,
        )
    else:
        sink = parsing_sink

    capture, capture_profile = create_capture(edge_cfg.capture_interface, sink=sink)
    if hasattr(audit_logger, "log"):
        audit_logger.log(
            "capture_profile",
            {
                "backend": capture_profile.backend,
                "af_packet_zero_copy_requested": capture_profile.af_packet_zero_copy_requested,
                "hardware_timestamping_requested": capture_profile.hardware_timestamping_requested,
            },
        )

    return capture, store, batcher, session_sink


def _flush_loop(batcher: EventBatcher, interval: int, stop_event: threading.Event) -> None:
    """Periodically flush batcher. Runs in a daemon thread."""
    while not stop_event.is_set():
        time.sleep(interval)
        try:
            batcher.flush()
        except TransportError:
            pass


def main() -> None:
    edge_cfg = EdgeConfig.from_env()

    edge_cfg.audit_log_path.parent.mkdir(parents=True, exist_ok=True)

    pg_config = PostgresConfig.from_env()
    _validate_startup(edge_cfg, pg_config)
    audit = create_audit_logger(edge_cfg.audit_log_path, pg_config)
    audit.log("startup", {"interface": edge_cfg.capture_interface})

    capture, store, batcher, session_sink = _build_pipeline(edge_cfg, pg_config, audit)

    stop_event = threading.Event()

    capture.start()
    audit.log("capture_started", {"interface": edge_cfg.capture_interface})

    if batcher:
        transport_cfg = TransportConfig.load()
        interval = transport_cfg.batch_interval_sec if transport_cfg else 60
        flush_thread = threading.Thread(
            target=_flush_loop, args=(batcher, interval, stop_event),
            name="transport-flush", daemon=True,
        )
        flush_thread.start()
        audit.log("transport_enabled", {"url": transport_cfg.url if transport_cfg else ""})

    use_auth = bool(os.environ.get("SECRET_KEY", "").strip())
    if use_auth:
        from edge.auth.bootstrap import ensure_initial_admin
        from edge.auth.database import init_engine
        init_engine(pg_config)
        ensure_initial_admin()
    dashboard = create_dashboard(
        asset_store=store,
        pg_config=pg_config,
        use_auth=use_auth,
        session_sink=session_sink,
        batcher=batcher,
    )

    def _shutdown(signum: int, frame: object) -> None:
        audit.log("shutdown", {"signal": signum})
        stop_event.set()
        capture.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    audit.log("dashboard_started", {
        "host": edge_cfg.dashboard_host,
        "port": edge_cfg.dashboard_port,
    })

    import uvicorn
    uvicorn.run(
        dashboard,
        host=edge_cfg.dashboard_host,
        port=edge_cfg.dashboard_port,
        log_level="warning",
    )


def _validate_startup(edge_cfg: EdgeConfig, pg_config: PostgresConfig) -> None:
    # Validate DB connectivity early (retry DNS / broker readiness in Docker)
    import psycopg

    last_db: BaseException | None = None
    for attempt in range(60):
        try:
            with psycopg.connect(pg_config.connection_string()) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
            break
        except psycopg.OperationalError as exc:
            last_db = exc
            if attempt + 1 < 60:
                time.sleep(1.0)
            else:
                raise last_db from None

    # Validate rule and zone config availability (paths vs cwd-independent)
    rules_dir = _project_root / "config" / "rules"
    if not rules_dir.is_dir():
        raise ValueError(f"Missing rules directory: {rules_dir}")

    zone_config = load_zone_config(edge_cfg.zones_file_path)
    validate_zone_config(zone_config)
    load_suppression_config(edge_cfg.suppression_file_path)
    load_asset_inventory(edge_cfg.asset_inventory_file_path)
    load_scoring_profile(edge_cfg.scoring_file_path)


if __name__ == "__main__":
    main()
