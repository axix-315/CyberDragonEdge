from __future__ import annotations

import importlib.util
from datetime import datetime, timezone
from pathlib import Path

from edge.eventing.calibration import EventSample, calculate_rule_metrics


def _load_acceptance_module():
    path = Path(__file__).resolve().parents[3] / "scripts" / "scoring_acceptance_check.py"
    spec = importlib.util.spec_from_file_location("scoring_acceptance_check", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[call-arg]
    return module


def test_acceptance_override_is_stricter_than_defaults() -> None:
    ts = datetime(2026, 4, 18, 10, 0, 0, tzinfo=timezone.utc)
    samples = [
        EventSample("e1", ts, "MODBUS_WRITE_TO_PLC", "HIGH", 0.8, "tp"),
        EventSample("e2", ts, "MODBUS_WRITE_TO_PLC", "HIGH", 0.8, "tp"),
        EventSample("e3", ts, "MODBUS_WRITE_TO_PLC", "LOW", 0.3, "fp"),
        EventSample("e4", ts, "GENERIC_RULE", "HIGH", 0.8, "tp"),
        EventSample("e5", ts, "GENERIC_RULE", "HIGH", 0.8, "tp"),
        EventSample("e6", ts, "GENERIC_RULE", "LOW", 0.3, "fp"),
    ]
    metrics = calculate_rule_metrics(samples)
    module = _load_acceptance_module()
    defaults = {"min_labeled": 3, "min_tp_precision": 0.6, "max_fp_rate": 0.5}
    per_rule = {"MODBUS_WRITE_TO_PLC": {"min_tp_precision": 0.9}}
    failures = module.evaluate_rule_failures(metrics, defaults, per_rule)
    assert any("MODBUS_WRITE_TO_PLC: tp_precision=" in x for x in failures)
