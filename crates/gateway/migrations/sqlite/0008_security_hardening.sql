-- Retain retired workspace keys across key rotation so pre-rotation E2E
-- ciphertexts remain readable under their original workspace_key_id.
CREATE TABLE workspace_keys_new (
    id                 text PRIMARY KEY,
    workspace_id       text NOT NULL REFERENCES workspaces (id),
    encapsulation_key  blob NOT NULL,
    kem_suite          text NOT NULL DEFAULT 'xwing-768',
    created_at         integer NOT NULL,
    active             integer NOT NULL DEFAULT 1
);

INSERT INTO workspace_keys_new (id, workspace_id, encapsulation_key, kem_suite, created_at, active)
SELECT id, workspace_id, encapsulation_key, kem_suite, created_at, 1
FROM workspace_keys;

DROP TABLE workspace_keys;
ALTER TABLE workspace_keys_new RENAME TO workspace_keys;

CREATE UNIQUE INDEX workspace_keys_active
    ON workspace_keys (workspace_id)
    WHERE active = 1;

ALTER TABLE secret_versions ADD COLUMN workspace_key_id text;

-- Backfill pre-upgrade E2E secret versions with their workspace's active key
-- so rotating the workspace key later never strands pre-0008 ciphertexts.
UPDATE secret_versions
SET workspace_key_id = (
    SELECT wk.id
    FROM workspace_keys wk
    WHERE wk.workspace_id = secret_versions.workspace_id
      AND wk.active = 1
    LIMIT 1
)
WHERE wrap_mode = 'e2e' AND workspace_key_id IS NULL;

ALTER TABLE secrets ADD COLUMN secret_format text NOT NULL DEFAULT 'raw';
ALTER TABLE byos_seats ADD COLUMN secret_format text NOT NULL DEFAULT 'raw';
