CREATE TABLE pairing_invitations (
    pairing_id TEXT PRIMARY KEY NOT NULL,
    invitation_token TEXT NOT NULL UNIQUE,
    requester TEXT NOT NULL,
    relay_origin TEXT NOT NULL,
    code_hash TEXT NOT NULL UNIQUE,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    acceptance_token TEXT,
    partner TEXT,
    accepted_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    CHECK (
        (acceptance_token IS NULL AND partner IS NULL AND accepted_at IS NULL)
        OR
        (acceptance_token IS NOT NULL AND partner IS NOT NULL AND accepted_at IS NOT NULL)
    )
) STRICT;

CREATE INDEX pairing_invitations_requester_expiry
    ON pairing_invitations (requester, expires_at DESC);
