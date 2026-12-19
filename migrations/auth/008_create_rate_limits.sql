-- migrate:up
-- UNLOGGED: skips WAL for cheap writes. Counters reset after a crash, which is fine here.
CREATE UNLOGGED TABLE IF NOT EXISTS rate_limits (
    key TEXT NOT NULL UNIQUE,
    window_start TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    count BIGINT NOT NULL,
    PRIMARY KEY (key, window_start)
);

CREATE INDEX IF NOT EXISTS rate_limits_expires_at_idx ON rate_limits (expires_at);

-- migrate:down
DROP INDEX IF EXISTS rate_limits_expires_at_idx;
DROP TABLE IF EXISTS rate_limits;
