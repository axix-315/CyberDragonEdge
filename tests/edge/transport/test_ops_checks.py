from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from edge.ops.transport_checks import (
    CheckIssue,
    check_cert_expiry,
    check_tls_pin_overlap,
)


def test_check_cert_expiry_missing_file_reports_issue(tmp_path: Path) -> None:
    missing = tmp_path / "missing.crt"
    issues = check_cert_expiry([missing], warn_days=30)
    assert any(i.code == "missing_cert" for i in issues)


def test_check_cert_expiry_warns_when_expiring_soon() -> None:
    # Use a known cert fixture from repo generated for tests.
    cert = Path("certs/client.crt")
    if not cert.exists():
        pytest.skip("certs/client.crt fixture missing")
    # Huge warn_days to force warning regardless of actual date.
    issues = check_cert_expiry([cert], warn_days=36500, now=datetime.now(timezone.utc))
    assert any(i.code in {"expiring_soon", "expired_cert"} for i in issues)


def test_check_tls_pin_overlap_flags_missing_pin_for_current() -> None:
    cert = Path("certs/server.crt")
    if not cert.exists():
        pytest.skip("certs/server.crt fixture missing")
    issues = check_tls_pin_overlap(
        pinned_fingerprints=("0" * 64,),
        current_server_cert=cert,
        next_server_cert=None,
    )
    assert any(i.code == "current_cert_not_pinned" for i in issues)


def test_check_tls_pin_overlap_reports_disabled_without_pins() -> None:
    issues = check_tls_pin_overlap(
        pinned_fingerprints=(),
        current_server_cert=None,
        next_server_cert=None,
    )
    assert issues == [CheckIssue("pinning_disabled", "No pinned fingerprints configured")]
