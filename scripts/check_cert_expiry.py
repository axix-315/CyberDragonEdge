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

from edge.ops.transport_checks import check_cert_expiry, env_int  # noqa: E402
from edge.transport.config import TransportConfig  # noqa: E402


def main() -> None:
    warn_days = env_int("EDGE_CERT_EXPIRY_WARN_DAYS", 30)
    cfg = TransportConfig.from_env()
    if cfg is None:
        print("Transport disabled; no cert expiry checks required.")
        return
    if cfg.client_cert_path is None:
        print("Transport uses http without client certs; no cert expiry checks required.")
        return
    certs = [cfg.client_cert_path]
    if cfg.ca_path is not None:
        certs.append(cfg.ca_path)
    issues = check_cert_expiry(certs, warn_days=warn_days)
    if issues:
        print("Certificate expiry check FAILED/WARN:")
        for i in issues:
            print(f"- {i.code}: {i.message}")
        raise SystemExit(1)
    print("Certificate expiry check OK")


if __name__ == "__main__":
    main()
