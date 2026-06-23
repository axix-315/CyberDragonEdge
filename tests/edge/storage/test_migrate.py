from __future__ import annotations

from edge.storage.migrate import _migration_versions


def test_migration_versions_returns_sorted_numbers() -> None:
    versions = _migration_versions()
    assert isinstance(versions, list)
    assert versions == sorted(versions)
    assert 1 in versions
