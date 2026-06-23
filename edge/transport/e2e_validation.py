from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(slots=True, frozen=True)
class ValidationIssue:
    code: str
    message: str


def validate_transport_status(
    status: dict[str, Any],
    require_enabled: bool = True,
    require_hmac: bool = True,
    require_tls_pinning: bool = True,
) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    if require_enabled and not bool(status.get("enabled", False)):
        issues.append(ValidationIssue("transport_disabled", "Transport batcher is not enabled"))
    if require_hmac and not bool(status.get("hmac_signing_enabled", False)):
        issues.append(ValidationIssue("hmac_disabled", "HMAC signing is not enabled"))
    if require_tls_pinning and not bool(status.get("tls_pinning_enabled", False)):
        issues.append(ValidationIssue("tls_pinning_disabled", "TLS pinning is not enabled"))
    if require_tls_pinning and int(status.get("tls_pinned_fingerprints_count", 0)) < 1:
        issues.append(ValidationIssue("missing_pins", "No pinned TLS fingerprints configured"))
    offline = status.get("offline_buffer")
    if offline is None:
        issues.append(ValidationIssue("offline_buffer_missing", "Offline buffer is not configured"))
    elif not isinstance(offline, dict):
        issues.append(ValidationIssue("offline_buffer_invalid", "Offline buffer status is not a JSON object"))
    else:
        if int(offline.get("max_events", 0)) < 1:
            issues.append(ValidationIssue("offline_buffer_limit_invalid", "Offline buffer max_events must be > 0"))
    return issues


def compare_buffer_trend(
    baseline_status: dict[str, Any],
    current_status: dict[str, Any],
    trend: str,
) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    baseline_count = _buffer_count(baseline_status)
    current_count = _buffer_count(current_status)
    if baseline_count is None or current_count is None:
        issues.append(ValidationIssue("offline_buffer_missing", "Cannot compare trend without offline buffer counts"))
        return issues

    if trend == "increase" and current_count <= baseline_count:
        issues.append(
            ValidationIssue(
                "buffer_not_increased",
                f"Expected buffered_event_count to increase (baseline={baseline_count}, current={current_count})",
            )
        )
    elif trend == "decrease" and current_count >= baseline_count:
        issues.append(
            ValidationIssue(
                "buffer_not_decreased",
                f"Expected buffered_event_count to decrease (baseline={baseline_count}, current={current_count})",
            )
        )
    elif trend == "same" and current_count != baseline_count:
        issues.append(
            ValidationIssue(
                "buffer_not_same",
                f"Expected buffered_event_count to remain same (baseline={baseline_count}, current={current_count})",
            )
        )
    return issues


def _buffer_count(status: dict[str, Any]) -> int | None:
    offline = status.get("offline_buffer")
    if not isinstance(offline, dict):
        return None
    try:
        return int(offline.get("buffered_event_count", 0))
    except (TypeError, ValueError):
        return None
