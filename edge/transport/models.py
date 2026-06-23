from __future__ import annotations

import uuid
from typing import Any

from edge.parsers.models import ProtocolEvent


def is_phase3_batch_envelope(d: dict[str, Any]) -> bool:
    """True when payload matches Phase 3 ingest envelope (see Core contract doc)."""
    return (
        isinstance(d.get("events"), list)
        and "batch_seq" in d
        and "edge_id" in d
        and "tenant_id" in d
    )


def _protocol_wire_name(event: ProtocolEvent) -> str:
    name = event.protocol.name.lower()
    if name == "opcua":
        return "opcua"
    return name


def _severity_for_event(event: ProtocolEvent) -> str:
    if getattr(event, "safety_impact", False):
        return "critical"
    if getattr(event, "is_control", False):
        return "high"
    fc = getattr(event, "function_code", None)
    if fc is not None and int(fc) in {5, 6, 15, 16}:
        return "medium"
    return "info"


def event_to_payload(event: ProtocolEvent) -> dict[str, Any]:
    """
    Convert a protocol event to Core Phase 3 ingest event shape.

    Includes ``raw`` for protocol-specific fields and legacy aliases
    (``src_ip``, ``dst_ip``, …) for downstream normalizers.
    """
    proto = _protocol_wire_name(event)
    raw: dict[str, Any] = {
        "src_port": event.src_port,
        "dst_port": event.dst_port,
    }
    if hasattr(event, "function_code"):
        raw["function_code"] = getattr(event, "function_code")
    if hasattr(event, "message_type"):
        raw["message_type"] = getattr(event, "message_type")
    if hasattr(event, "action_type"):
        raw["action_type"] = getattr(event, "action_type")
    if hasattr(event, "object_reference"):
        raw["object_reference"] = getattr(event, "object_reference")
    if hasattr(event, "exception_code"):
        raw["exception_code"] = getattr(event, "exception_code")
    if hasattr(event, "object_group"):
        raw["object_group"] = getattr(event, "object_group")
    if hasattr(event, "variation"):
        raw["variation"] = getattr(event, "variation")
    if hasattr(event, "anonymous_access"):
        raw["anonymous_access"] = getattr(event, "anonymous_access")

    base: dict[str, Any] = {
        "event_id": str(uuid.uuid4()),
        "timestamp": event.timestamp.isoformat(),
        "source_type": proto,
        "source_ip": event.src_ip,
        "dest_ip": event.dst_ip,
        "protocol": proto,
        "raw": {k: v for k, v in raw.items() if v is not None},
        "anomaly_score": 0.0,
        "severity": _severity_for_event(event),
        # Legacy field names (Core / normalizer compatibility)
        "src_ip": event.src_ip,
        "src_port": event.src_port,
        "dst_ip": event.dst_ip,
        "dst_port": event.dst_port,
    }
    if hasattr(event, "function_code"):
        base["function_code"] = getattr(event, "function_code")
    if hasattr(event, "message_type"):
        base["message_type"] = getattr(event, "message_type")
    if hasattr(event, "action_type"):
        base["action_type"] = getattr(event, "action_type")
    if hasattr(event, "object_reference"):
        base["object_reference"] = getattr(event, "object_reference")
    if hasattr(event, "exception_code"):
        base["exception_code"] = getattr(event, "exception_code")
    if hasattr(event, "object_group"):
        base["object_group"] = getattr(event, "object_group")
    if hasattr(event, "variation"):
        base["variation"] = getattr(event, "variation")
    if hasattr(event, "anonymous_access"):
        base["anonymous_access"] = getattr(event, "anonymous_access")
    return {k: v for k, v in base.items() if v is not None}


def build_batch_payload(
    events: list[dict[str, Any]],
    *,
    tenant_id: str,
    edge_id: str,
    batch_seq: int,
) -> dict[str, Any]:
    """Build Phase 3 ingest batch body (``hmac`` added by transport client after signing)."""
    return {
        "tenant_id": tenant_id,
        "events": events,
        "edge_id": edge_id,
        "batch_seq": int(batch_seq),
    }
