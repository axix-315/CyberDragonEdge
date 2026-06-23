"""
Asset fingerprinting layer for CyberDragon Edge Collector.

Deduplicates endpoints by IP, tracks first_seen/last_seen,
attaches observed protocols and optional vendor via OUI lookup.
"""

from __future__ import annotations

__all__: list[str] = []
