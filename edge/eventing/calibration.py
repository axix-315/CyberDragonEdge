from __future__ import annotations

import csv
import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg

from edge.storage.config import PostgresConfig

_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass(slots=True, frozen=True)
class EventSample:
    event_id: str
    created_at: datetime
    rule_id: str
    severity: str
    confidence: float
    label: str = "unlabeled"


@dataclass(slots=True, frozen=True)
class RuleMetrics:
    rule_id: str
    total: int
    labeled: int
    tp: int
    fp: int
    benign: int
    uncertain: int
    tp_precision: float
    fp_rate: float
    avg_confidence: float
    avg_confidence_tp: float
    high_or_critical_rate: float
    critical_rate: float


def load_labels_csv(path: Path | None) -> dict[str, str]:
    if path is None or not path.exists():
        return {}
    labels: dict[str, str] = {}
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            event_id = str(row.get("event_id", "")).strip()
            label = str(row.get("label", "")).strip().lower()
            if not event_id or not label:
                continue
            labels[event_id] = label
    return labels


def fetch_security_events(
    config: PostgresConfig,
    hours: int = 24,
    limit: int = 5000,
    labels_by_event_id: dict[str, str] | None = None,
) -> list[EventSample]:
    labels_by_event_id = labels_by_event_id or {}
    now = datetime.now(timezone.utc)
    samples: list[EventSample] = []
    with psycopg.connect(config.connection_string()) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT event_id, created_at, rule_id, severity, confidence
                FROM security_events
                WHERE created_at >= %s
                ORDER BY created_at DESC
                LIMIT %s
                """,
                (now.replace(microsecond=0) - timedelta(hours=hours), limit),
            )
            for event_id, created_at, rule_id, severity, confidence in cur.fetchall():
                label = labels_by_event_id.get(str(event_id), "unlabeled")
                samples.append(
                    EventSample(
                        event_id=str(event_id),
                        created_at=created_at,
                        rule_id=str(rule_id),
                        severity=str(severity).upper(),
                        confidence=float(confidence),
                        label=label,
                    )
                )
    return samples


def calculate_rule_metrics(samples: list[EventSample]) -> list[RuleMetrics]:
    buckets: dict[str, list[EventSample]] = defaultdict(list)
    for s in samples:
        buckets[s.rule_id].append(s)

    out: list[RuleMetrics] = []
    for rule_id, items in sorted(buckets.items()):
        total = len(items)
        labeled_items = [x for x in items if x.label != "unlabeled"]
        labeled = len(labeled_items)
        tp = sum(1 for x in labeled_items if x.label in {"tp", "true_positive"})
        fp = sum(1 for x in labeled_items if x.label in {"fp", "false_positive"})
        benign = sum(1 for x in labeled_items if x.label in {"benign", "expected_benign"})
        uncertain = sum(1 for x in labeled_items if x.label in {"uncertain"})
        precision_den = tp + fp
        tp_precision = (tp / precision_den) if precision_den else 0.0
        fp_rate = (fp / labeled) if labeled else 0.0
        avg_conf = sum(x.confidence for x in items) / total if total else 0.0
        tp_items = [x for x in labeled_items if x.label in {"tp", "true_positive"}]
        avg_conf_tp = (sum(x.confidence for x in tp_items) / len(tp_items)) if tp_items else 0.0
        high_or_critical = sum(1 for x in items if _SEVERITY_RANK.get(x.severity, 2) >= _SEVERITY_RANK["HIGH"])
        critical = sum(1 for x in items if x.severity == "CRITICAL")
        out.append(
            RuleMetrics(
                rule_id=rule_id,
                total=total,
                labeled=labeled,
                tp=tp,
                fp=fp,
                benign=benign,
                uncertain=uncertain,
                tp_precision=tp_precision,
                fp_rate=fp_rate,
                avg_confidence=avg_conf,
                avg_confidence_tp=avg_conf_tp,
                high_or_critical_rate=(high_or_critical / total) if total else 0.0,
                critical_rate=(critical / total) if total else 0.0,
            )
        )
    return out


def dump_metrics_json(metrics: list[RuleMetrics], output_path: Path) -> None:
    rows = [
        {
            "rule_id": m.rule_id,
            "total": m.total,
            "labeled": m.labeled,
            "tp": m.tp,
            "fp": m.fp,
            "benign": m.benign,
            "uncertain": m.uncertain,
            "tp_precision": round(m.tp_precision, 4),
            "fp_rate": round(m.fp_rate, 4),
            "avg_confidence": round(m.avg_confidence, 4),
            "avg_confidence_tp": round(m.avg_confidence_tp, 4),
            "high_or_critical_rate": round(m.high_or_critical_rate, 4),
            "critical_rate": round(m.critical_rate, 4),
        }
        for m in metrics
    ]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(rows, indent=2), encoding="utf-8")
