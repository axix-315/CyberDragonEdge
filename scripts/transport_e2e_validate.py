#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

_project_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_project_root))

try:
    from dotenv import load_dotenv

    load_dotenv(_project_root / ".env")
except ImportError:
    pass

from edge.transport.e2e_validation import compare_buffer_trend, validate_transport_status  # noqa: E402


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Validate Edge transport E2E readiness/runtime state")
    p.add_argument("--base-url", default="http://127.0.0.1:8000", help="Edge dashboard base URL")
    p.add_argument("--status-path", default="/api/transport/status", help="Transport status endpoint path")
    p.add_argument("--auth-username", default="", help="Dashboard username for auth login")
    p.add_argument("--auth-password", default="", help="Dashboard password for auth login")
    p.add_argument("--require-hmac", action="store_true", help="Fail if hmac_signing_enabled=false")
    p.add_argument("--require-tls-pinning", action="store_true", help="Fail if tls_pinning_enabled=false")
    p.add_argument("--poll-seconds", type=float, default=0.0, help="Wait before collecting status")
    p.add_argument(
        "--snapshot-out",
        default="",
        help="Write current status snapshot JSON to this path for later comparison",
    )
    p.add_argument(
        "--compare-snapshot-in",
        default="",
        help="Compare current status against prior snapshot JSON",
    )
    p.add_argument(
        "--expect-buffer-trend",
        choices=["increase", "decrease", "same"],
        default="",
        help="Expected buffered_event_count trend vs snapshot",
    )
    return p.parse_args()


def _login_if_needed(session: requests.Session, base_url: str, username: str, password: str) -> None:
    if not username or not password:
        return
    resp = session.post(
        f"{base_url.rstrip('/')}/auth/login",
        data={"username": username, "password": password},
        timeout=10,
        allow_redirects=False,
    )
    if resp.status_code not in (200, 302):
        raise RuntimeError(f"Auth login failed: status={resp.status_code}")


def _fetch_status(session: requests.Session, base_url: str, status_path: str) -> dict[str, Any]:
    resp = session.get(f"{base_url.rstrip('/')}{status_path}", timeout=10)
    resp.raise_for_status()
    data = resp.json()
    if not isinstance(data, dict):
        raise RuntimeError("Transport status response is not a JSON object")
    return data


def _write_snapshot(path: Path, status: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "transport_status": status,
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")


def _read_snapshot(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    status = data.get("transport_status")
    if not isinstance(status, dict):
        raise RuntimeError(f"Snapshot missing transport_status object: {path}")
    return status


def main() -> None:
    args = parse_args()
    if args.expect_buffer_trend and not args.compare_snapshot_in:
        raise SystemExit("--expect-buffer-trend requires --compare-snapshot-in")
    if args.poll_seconds > 0:
        time.sleep(args.poll_seconds)

    with requests.Session() as session:
        _login_if_needed(session, args.base_url, args.auth_username, args.auth_password)
        status = _fetch_status(session, args.base_url, args.status_path)

    issues = validate_transport_status(
        status=status,
        require_enabled=True,
        require_hmac=args.require_hmac,
        require_tls_pinning=args.require_tls_pinning,
    )
    if args.compare_snapshot_in:
        baseline = _read_snapshot(Path(args.compare_snapshot_in))
        trend = args.expect_buffer_trend or "same"
        issues.extend(compare_buffer_trend(baseline, status, trend))

    print(
        "Transport E2E validation snapshot: "
        f"enabled={status.get('enabled')} "
        f"hmac={status.get('hmac_signing_enabled')} "
        f"tls_pinning={status.get('tls_pinning_enabled')} "
        f"buffered={((status.get('offline_buffer') or {}).get('buffered_event_count'))}"
    )
    if args.snapshot_out:
        _write_snapshot(Path(args.snapshot_out), status)
        print(f"Snapshot written: {args.snapshot_out}")

    if issues:
        print("Validation FAILED:")
        for i in issues:
            print(f"- {i.code}: {i.message}")
        raise SystemExit(1)
    print("Validation PASSED")


if __name__ == "__main__":
    main()
