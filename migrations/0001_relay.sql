CREATE TABLE IF NOT EXISTS relay_requests (
    request_id TEXT PRIMARY KEY NOT NULL,
    version INTEGER NOT NULL,
    request_token TEXT NOT NULL UNIQUE,
    requester TEXT NOT NULL,
    partner TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    period_start INTEGER NOT NULL,
    grant_index INTEGER NOT NULL,
    max_turns INTEGER NOT NULL,
    grant_expiry_secs INTEGER NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'denied', 'granted', 'expired')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS relay_requests_partner_status
    ON relay_requests (partner, status, created_at DESC);

CREATE INDEX IF NOT EXISTS relay_requests_requester_created
    ON relay_requests (requester, created_at DESC);

CREATE TABLE IF NOT EXISTS relay_grants (
    grant_id TEXT PRIMARY KEY NOT NULL,
    request_id TEXT NOT NULL UNIQUE,
    grant_token TEXT NOT NULL UNIQUE,
    requester TEXT NOT NULL,
    issuer TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    period_start INTEGER NOT NULL,
    grant_index INTEGER NOT NULL,
    turns INTEGER NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (request_id) REFERENCES relay_requests (request_id)
) STRICT;

CREATE INDEX IF NOT EXISTS relay_grants_requester_created
    ON relay_grants (requester, created_at DESC);
