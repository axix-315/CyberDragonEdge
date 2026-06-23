from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

GENESIS_HASH = "GENESIS"


@dataclass(slots=True, frozen=True)
class VerificationFailure:
    line_number: int
    code: str
    message: str


@dataclass(slots=True, frozen=True)
class VerificationReport:
    total_lines: int
    chained_lines: int
    valid: bool
    failures: list[VerificationFailure]


def canonical_entry_payload(entry: dict[str, Any]) -> bytes:
    payload = {
        "timestamp": entry.get("timestamp"),
        "action": entry.get("action"),
        "details": entry.get("details", {}),
        "prev_hash": entry.get("prev_hash", GENESIS_HASH),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def compute_entry_hash(entry: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_entry_payload(entry)).hexdigest().lower()


def discover_last_chain_hash(log_path: Path) -> str:
    if not log_path.exists():
        return GENESIS_HASH
    last_hash = GENESIS_HASH
    for raw in log_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        entry_hash = entry.get("entry_hash")
        if isinstance(entry_hash, str) and entry_hash:
            last_hash = entry_hash.lower()
    return last_hash


def verify_audit_hash_chain(log_path: Path, allow_legacy_lines: bool = True) -> VerificationReport:
    if not log_path.exists():
        return VerificationReport(total_lines=0, chained_lines=0, valid=True, failures=[])

    failures: list[VerificationFailure] = []
    total_lines = 0
    chained_lines = 0
    expected_prev = GENESIS_HASH
    seen_any_chained = False

    for idx, raw in enumerate(log_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        total_lines += 1
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as e:
            failures.append(VerificationFailure(idx, "invalid_json", f"Invalid JSON line: {e}"))
            continue

        prev_hash = entry.get("prev_hash")
        entry_hash = entry.get("entry_hash")
        if prev_hash is None or entry_hash is None:
            if allow_legacy_lines and not seen_any_chained:
                continue
            failures.append(
                VerificationFailure(idx, "missing_hash_fields", "Entry does not include prev_hash/entry_hash")
            )
            continue

        chained_lines += 1
        seen_any_chained = True
        prev_hash_str = str(prev_hash).lower()
        entry_hash_str = str(entry_hash).lower()

        if prev_hash_str != expected_prev.lower():
            failures.append(
                VerificationFailure(
                    idx,
                    "prev_hash_mismatch",
                    f"Expected prev_hash={expected_prev}, got {prev_hash}",
                )
            )

        expected_hash = compute_entry_hash(entry)
        if entry_hash_str != expected_hash:
            failures.append(
                VerificationFailure(
                    idx,
                    "entry_hash_mismatch",
                    "entry_hash does not match computed hash",
                )
            )

        expected_prev = entry_hash_str

    return VerificationReport(
        total_lines=total_lines,
        chained_lines=chained_lines,
        valid=len(failures) == 0,
        failures=failures,
    )
