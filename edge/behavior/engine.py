from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from uuid import uuid4

from edge.detection.models import DetectionHit
from edge.session.models import SessionSnapshot

from .baseline import EWMABaseline
from .deviation import zscore


@dataclass(slots=True)
class BehaviorEngine:
    """Generates lightweight behavioral anomalies from EWMA deviations."""

    baseline: EWMABaseline = field(default_factory=EWMABaseline)
    min_samples: int = 8
    z_threshold: float = 3.0
    metric_z_threshold: float = 2.5
    _metric_baselines: dict[str, dict[str, tuple[float, float, int]]] = field(default_factory=dict)

    def evaluate(self, session: SessionSnapshot, ts: datetime) -> list[DetectionHit]:
        key = f"{session.src_ip}|{session.dst_ip}|{session.protocol.value}"
        metric_hits = self._evaluate_metrics(session, key, ts)
        prev_state = self.baseline.get_state(key)
        observed, state = self.baseline.observe_sessions_per_minute(key, ts)
        if prev_state is None or prev_state.sample_count < self.min_samples:
            return metric_hits

        # Absolute safety tripwire: if the observed rate within the 1-minute window
        # crosses a high threshold, emit immediately even if EWMA adapts during a ramp.
        # This supports deterministic detection of bursty reconnaissance patterns.
        if observed >= 100.0:
            return metric_hits + [
                DetectionHit(
                    id=str(uuid4()),
                    rule_id="HIGH_POLLING_RATE_ANOMALY",
                    timestamp=datetime.now(timezone.utc),
                    severity="HIGH",
                    reason="Observed sessions-per-minute exceeded absolute burst threshold.",
                    tags=("behavior", "anomaly", "polling", "burst"),
                    evidence={
                        "session_id": session.session_id,
                        "src_ip": session.src_ip,
                        "dst_ip": session.dst_ip,
                        "observed_sessions_per_min": observed,
                        "baseline_mean": round(prev_state.ewma_mean, 3),
                        "baseline_var": round(prev_state.ewma_var, 3),
                        "threshold": 100,
                    },
                )
            ]

        score = zscore(observed, prev_state.ewma_mean, prev_state.ewma_var)
        if score < self.z_threshold or observed <= prev_state.ewma_mean:
            return metric_hits

        return metric_hits + [
            DetectionHit(
                id=str(uuid4()),
                rule_id="HIGH_POLLING_RATE_ANOMALY",
                timestamp=datetime.now(timezone.utc),
                severity="MEDIUM",
                reason="Observed sessions-per-minute deviates from EWMA baseline.",
                tags=("behavior", "anomaly", "polling"),
                evidence={
                    "session_id": session.session_id,
                    "src_ip": session.src_ip,
                    "dst_ip": session.dst_ip,
                    "observed_sessions_per_min": observed,
                    "baseline_mean": round(prev_state.ewma_mean, 3),
                    "baseline_var": round(prev_state.ewma_var, 3),
                    "zscore": round(score, 3),
                },
            )
        ]

    def status(self) -> dict[str, object]:
        summary = self.baseline.summary()
        return {
            "min_samples": self.min_samples,
            "z_threshold": self.z_threshold,
            "metric_z_threshold": self.metric_z_threshold,
            "active_keys": len(summary),
            "states": summary,
            "metric_states": {
                k: {
                    metric: {"mean": round(v[0], 3), "var": round(v[1], 3), "sample_count": v[2]}
                    for metric, v in metrics.items()
                }
                for k, metrics in self._metric_baselines.items()
            },
        }

    def _evaluate_metrics(self, session: SessionSnapshot, key: str, ts: datetime) -> list[DetectionHit]:
        del ts
        metrics = self._metric_baselines.setdefault(key, {})
        observed = {
            "packet_size_mean": (session.byte_count / max(1, session.packet_count)),
            "write_ratio": 1.0 if (session.operation or "").upper() == "WRITE" else 0.0,
            "function_code_value": float(session.function_code or 0),
            "burst_packets": float(session.packet_count),
        }
        hits: list[DetectionHit] = []
        for metric_name, value in observed.items():
            prev = metrics.get(metric_name)
            if prev is None:
                metrics[metric_name] = (value, 1.0, 1)
                continue
            mean, var, sample_count = prev
            if sample_count >= self.min_samples:
                score = zscore(value, mean, var)
                if score >= self.metric_z_threshold and value > mean:
                    hits.append(
                        DetectionHit(
                            id=str(uuid4()),
                            rule_id=f"BEHAVIOR_{metric_name.upper()}_ANOMALY",
                            timestamp=datetime.now(timezone.utc),
                            severity="MEDIUM",
                            reason=f"Behavior metric '{metric_name}' deviates from EWMA baseline.",
                            tags=("behavior", "anomaly", metric_name),
                            evidence={
                                "session_id": session.session_id,
                                "src_ip": session.src_ip,
                                "dst_ip": session.dst_ip,
                                "metric": metric_name,
                                "observed": round(value, 4),
                                "baseline_mean": round(mean, 4),
                                "baseline_var": round(var, 4),
                                "zscore": round(score, 3),
                            },
                        )
                    )
            alpha = self.baseline.alpha
            new_mean = alpha * value + (1.0 - alpha) * mean
            diff = value - mean
            new_var = alpha * (diff * diff) + (1.0 - alpha) * max(var, 1e-6)
            metrics[metric_name] = (new_mean, max(new_var, 1e-6), sample_count + 1)
        return hits
