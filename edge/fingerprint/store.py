from __future__ import annotations

from .interfaces import AssetStore
from .models import Asset


class InMemoryAssetStore(AssetStore):
    """In-memory implementation of AssetStore for tests and default use."""

    def __init__(self) -> None:
        self._by_ip: dict[str, Asset] = {}

    def get_by_ip(self, ip: str) -> Asset | None:
        return self._by_ip.get(ip)

    def add_or_update(self, asset: Asset) -> None:
        self._by_ip[asset.ip] = asset

    def list_all(self) -> list[Asset]:
        return list(self._by_ip.values())
