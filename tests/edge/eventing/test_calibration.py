from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from edge.eventing.calibration import EventSample, calculate_rule_metrics, load_labels_csv


def test_load_labels_csv_parses_valid_rows(tmp_path: Path) -> None:
    p = tmp_path / "labels.csv"
    p.write_text(
        "event_id,label\n"
        "e1,tp\n"
        "e2,fp\n"
        ",tp\n"
        "e3,\n",
        encoding="utf-8",
    )
    labels = load_labels_csv(p)
    assert labels == {"e1": "tp", "e2": "fp"}


def test_calculate_rule_metrics_handles_unlabeled_heavy_data() -> None:
    ts = datetime(2026, 4, 17, 12, 0, 0, tzinfo=timezone.utc)
    samples = [
        EventSample("e1", ts, "R1", "HIGH", 0.9, "unlabeled"),
        EventSample("e2", ts, "R1", "MEDIUM", 0.7, "unlabeled"),
        EventSample("e3", ts, "R1", "CRITICAL", 0.95, "tp"),
    ]
    metrics = calculate_rule_metrics(samples)
    assert len(metrics) == 1
    m = metrics[0]
    assert m.rule_id == "R1"
    assert m.total == 3
    assert m.labeled == 1
    assert m.tp == 1
    assert m.fp == 0
    assert m.tp_precision == 1.0


def test_calculate_rule_metrics_precision_and_fp_rate() -> None:
    ts = datetime(2026, 4, 17, 12, 0, 0, tzinfo=timezone.utc)
    samples = [
        EventSample("e1", ts, "R2", "HIGH", 0.9, "tp"),
        EventSample("e2", ts, "R2", "HIGH", 0.8, "tp"),
        EventSample("e3", ts, "R2", "LOW", 0.4, "fp"),
    ]
    m = calculate_rule_metrics(samples)[0]
    assert m.labeled == 3
    assert m.tp == 2
    assert m.fp == 1
    assert round(m.tp_precision, 2) == 0.67
    assert round(m.fp_rate, 2) == 0.33
