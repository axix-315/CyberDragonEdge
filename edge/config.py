from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True, frozen=True)
class EdgeConfig:
    """Top-level Edge Collector configuration from environment."""

    capture_interface: str
    oui_file_path: Path
    audit_log_path: Path
    dashboard_host: str
    dashboard_port: int
    zones_file_path: Path
    suppression_file_path: Path
    asset_inventory_file_path: Path
    scoring_file_path: Path
    behavior_min_samples: int
    behavior_z_threshold: float

    @classmethod
    def from_env(cls) -> EdgeConfig:
        interface = os.environ.get("EDGE_CAPTURE_INTERFACE", "eth0")
        oui = os.environ.get("EDGE_OUI_FILE", "data/oui.txt")
        audit = os.environ.get("EDGE_AUDIT_LOG", "logs/audit.jsonl")
        dash_host = os.environ.get("EDGE_DASHBOARD_HOST", "127.0.0.1")
        dash_port_s = os.environ.get("EDGE_DASHBOARD_PORT", "8000")
        zones_file = os.environ.get("EDGE_ZONES_FILE", "config/zones.yaml")
        suppression_file = os.environ.get("EDGE_SUPPRESSION_FILE", "config/suppression.yaml")
        inventory_file = os.environ.get("EDGE_ASSET_INVENTORY_FILE", "config/asset_inventory.yaml")
        scoring_file = os.environ.get("EDGE_SCORING_FILE", "config/scoring.yaml")
        behavior_min_samples_s = os.environ.get("EDGE_BEHAVIOR_MIN_SAMPLES", "8")
        behavior_z_threshold_s = os.environ.get("EDGE_BEHAVIOR_Z_THRESHOLD", "3.0")
        try:
            dash_port = int(dash_port_s)
        except ValueError:
            dash_port = 8000
        try:
            behavior_min_samples = int(behavior_min_samples_s)
        except ValueError:
            behavior_min_samples = 8
        try:
            behavior_z_threshold = float(behavior_z_threshold_s)
        except ValueError:
            behavior_z_threshold = 3.0
        return cls(
            capture_interface=interface,
            oui_file_path=Path(oui),
            audit_log_path=Path(audit),
            dashboard_host=dash_host,
            dashboard_port=dash_port,
            zones_file_path=Path(zones_file),
            suppression_file_path=Path(suppression_file),
            asset_inventory_file_path=Path(inventory_file),
            scoring_file_path=Path(scoring_file),
            behavior_min_samples=behavior_min_samples,
            behavior_z_threshold=behavior_z_threshold,
        )
