-- Persisted session snapshots for historical session analytics.

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    src_ip VARCHAR(45) NOT NULL,
    dst_ip VARCHAR(45) NOT NULL,
    src_port INTEGER NOT NULL,
    dst_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    operation TEXT,
    function_code INTEGER,
    register_addr INTEGER,
    packet_count BIGINT NOT NULL,
    byte_count BIGINT NOT NULL,
    duration_seconds DOUBLE PRECISION NOT NULL,
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    flags JSONB NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_sessions_last_seen ON sessions (last_seen DESC);
