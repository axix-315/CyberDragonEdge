#!/usr/bin/env python3
from __future__ import annotations

import os
import sys
from pathlib import Path

_project_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_project_root))

try:
    from dotenv import load_dotenv

    load_dotenv(_project_root / ".env")
except ImportError:
    pass

from edge.ops.transport_checks import check_tls_pin_overlap  # noqa: E402
from edge.transport.config import TransportConfig  # noqa: E402


def main() -> None:
    cfg = TransportConfig.from_env()
    if cfg is None:
        print("Transport disabled; TLS pin overlap check skipped.")
        return
    current = os.environ.get("EDGE_SERVER_CERT_CURRENT_PATH", "").strip()
    nxt = os.environ.get("EDGE_SERVER_CERT_NEXT_PATH", "").strip()
    current_path = Path(current) if current else None
    next_path = Path(nxt) if nxt else None
    issues = check_tls_pin_overlap(
        pinned_fingerprints=cfg.pinned_server_cert_sha256,
        current_server_cert=current_path,
        next_server_cert=next_path,
    )
    if issues:
        print("TLS pin overlap check FAILED/WARN:")
        for i in issues:
            print(f"- {i.code}: {i.message}")
        raise SystemExit(1)
    print("TLS pin overlap check OK")


if __name__ == "__main__":
    main()
