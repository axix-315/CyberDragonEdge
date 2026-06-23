"""
Secure outbound mTLS transport for CyberDragon Edge Collector.

Batches JSON events and sends via HTTPS with client certificate.
No inbound API; fail closed on misconfiguration or send failure.
"""

from __future__ import annotations

__all__: list[str] = []
