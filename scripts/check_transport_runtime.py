#!/usr/bin/env python3
from __future__ import annotations

import sys
from pathlib import Path

_project_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_project_root))

try:
    from dotenv import load_dotenv

    load_dotenv(_project_root / ".env")
except ImportError:
    pass

from edge.ops.transport_checks import check_transport_runtime_env  # noqa: E402


def main() -> None:
    cfg, issues = check_transport_runtime_env()
    if cfg is not None:
        print("Transport runtime config:")
        print(f"- url: {cfg.url}")
        print(f"- batch_interval_sec: {cfg.batch_interval_sec}")
        print(f"- batch_max_size: {cfg.batch_max_size}")
        print(f"- max_retries: {cfg.max_retries}")
        print(f"- offline_buffer_db_path: {cfg.offline_buffer_db_path}")
        print(f"- offline_buffer_max_events: {cfg.offline_buffer_max_events}")
        print(f"- hmac_signing_enabled: {cfg.hmac_signing_secret is not None}")
        print(f"- tls_pinning_enabled: {len(cfg.pinned_server_cert_sha256) > 0}")
    blocking = [i for i in issues if i.code != "transport_disabled"]
    if blocking:
        print("Transport runtime checks FAILED:")
        for i in blocking:
            print(f"- {i.code}: {i.message}")
        raise SystemExit(1)
    if issues and not blocking:
        # Informational only when URL unset.
        print(issues[0].message)
    print("Transport runtime checks OK")


if __name__ == "__main__":
    main()
