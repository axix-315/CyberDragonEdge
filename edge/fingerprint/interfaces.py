from __future__ import annotations

from typing import Protocol, runtime_checkable

from .models import Asset


@runtime_checkable
class AssetStore(Protocol):
    """Storage for fingerprinted assets keyed by IP."""

    def get_by_ip(self, ip: str) -> Asset | None:
        """Return the asset for the given IP, or None."""

    def add_or_update(self, asset: Asset) -> None:
        """Insert or replace asset (by IP)."""

    def list_all(self) -> list[Asset]:
        """Return all stored assets."""
