-- BYOS stacked subscription seat pool and single-writer OAuth renewal leases.
-- Stores metadata, failover priority, cooldowns, and monotonic renewal fencing
-- tokens only. Secret plaintext and OAuth tokens remain in encrypted secret
-- versions (CRD2 E2E ciphertext in production).

CREATE TABLE byos_seats (
    id                  text PRIMARY KEY,
    workspace_id        text NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    provider            text NOT NULL,
    label               text NOT NULL,
    plan                text NOT NULL,
    account_hint        text NOT NULL,
    secret_name         text NOT NULL,
    priority            integer NOT NULL DEFAULT 0,
    enabled             integer NOT NULL DEFAULT 1,
    cooldown_until      integer,
    cooldown_reason     text,
    token_expires_at    integer,
    renewal_lease_owner text,
    renewal_lease_until integer,
    renewal_fence       integer NOT NULL DEFAULT 0,
    created_at          integer NOT NULL,
    updated_at          integer NOT NULL
);

CREATE UNIQUE INDEX idx_byos_seats_workspace_secret
    ON byos_seats (workspace_id, secret_name);

CREATE INDEX idx_byos_seats_pool
    ON byos_seats (workspace_id, provider, priority, id);
