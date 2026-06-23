"""
Edge event batch transport (mTLS + HMAC).

Alias module for EventBatcher — buffers protocol events and ships batches to Core ingest.
"""

from __future__ import annotations

from edge.transport.batcher import EventBatcher
from edge.transport.cert_check import client_cert_days_remaining, validate_transport_certificates

__all__ = [
    "EventBatcher",
    "client_cert_days_remaining",
    "validate_transport_certificates",
]
