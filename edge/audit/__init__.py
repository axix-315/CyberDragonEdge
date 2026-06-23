"""
Immutable audit logging for CyberDragon Edge Collector.

Append-only structured JSON logs. No overwrites, no deletes.
"""

from __future__ import annotations

from .hashchain import (
    GENESIS_HASH,
    VerificationFailure,
    VerificationReport,
    compute_entry_hash,
    verify_audit_hash_chain,
)
from .logger import AuditLogger, create_audit_logger

__all__ = [
    "GENESIS_HASH",
    "VerificationFailure",
    "VerificationReport",
    "compute_entry_hash",
    "verify_audit_hash_chain",
    "AuditLogger",
    "create_audit_logger",
]
