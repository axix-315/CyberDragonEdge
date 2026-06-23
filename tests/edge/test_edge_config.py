from __future__ import annotations

import os

from edge.config import EdgeConfig


def test_edge_config_reads_behavior_and_zone_env() -> None:
    backup = {k: os.environ.get(k) for k in (
        "EDGE_CAPTURE_INTERFACE",
        "EDGE_ZONES_FILE",
        "EDGE_BEHAVIOR_MIN_SAMPLES",
        "EDGE_BEHAVIOR_Z_THRESHOLD",
    )}
    try:
        os.environ["EDGE_CAPTURE_INTERFACE"] = "lo"
        os.environ["EDGE_ZONES_FILE"] = "config/zones.yaml"
        os.environ["EDGE_BEHAVIOR_MIN_SAMPLES"] = "5"
        os.environ["EDGE_BEHAVIOR_Z_THRESHOLD"] = "1.5"
        cfg = EdgeConfig.from_env()
        assert cfg.capture_interface == "lo"
        assert str(cfg.zones_file_path).endswith("config/zones.yaml")
        assert cfg.behavior_min_samples == 5
        assert cfg.behavior_z_threshold == 1.5
    finally:
        for k, v in backup.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
