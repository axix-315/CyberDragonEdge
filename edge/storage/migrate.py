from __future__ import annotations

import re
from pathlib import Path

from .config import PostgresConfig

_MIGRATIONS_DIR: Path = Path(__file__).resolve().parent / "migrations"
_VERSION_PATTERN = re.compile(r"^(\d+)_")


def _migration_versions() -> list[int]:
    """Return sorted list of migration version numbers from filenames."""
    versions: list[int] = []
    if not _MIGRATIONS_DIR.exists():
        return versions
    for path in _MIGRATIONS_DIR.glob("*.sql"):
        match = _VERSION_PATTERN.match(path.name)
        if match:
            versions.append(int(match.group(1)))
    return sorted(versions)


def run_migrations(config: PostgresConfig) -> None:
    """
    Run all pending SQL migrations in order.

    Uses schema_version table to record applied versions.
    Idempotent: safe to call multiple times.
    """
    import psycopg
    versions = _migration_versions()
    if not versions:
        return
    conn_str = config.connection_string()
    with psycopg.connect(conn_str) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_version (
                    version INTEGER PRIMARY KEY,
                    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
                )
                """
            )
            cur.execute("SELECT version FROM schema_version ORDER BY version")
            applied = {row[0] for row in cur.fetchall()}
        for ver in versions:
            if ver in applied:
                continue
            matches = list(_MIGRATIONS_DIR.glob(f"{ver:03d}_*.sql"))
            if not matches:
                continue
            sql = matches[0].read_text(encoding="utf-8")
            # Run each statement separately (psycopg3 does not run multiple statements in one execute).
            # Strip leading comment lines per chunk so statements like:
            #   -- comment
            #   CREATE TABLE ...
            # are not accidentally skipped.
            statements: list[str] = []
            for chunk in sql.split(";"):
                raw = chunk.strip()
                if not raw:
                    continue
                lines = [ln for ln in raw.splitlines() if not ln.strip().startswith("--")]
                stmt = "\n".join(lines).strip()
                if not stmt:
                    continue
                upper = stmt.upper()
                if upper.startswith("CREATE") or upper.startswith("INSERT") or upper.startswith("ALTER"):
                    statements.append(stmt)
            with conn.cursor() as cur:
                for stmt in statements:
                    if stmt:
                        cur.execute(stmt)
                conn.commit()
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO schema_version (version) VALUES (%s)",
                    (ver,),
                )
                conn.commit()
