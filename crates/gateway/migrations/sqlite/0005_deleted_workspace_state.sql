-- no-transaction
-- End-to-end deletion removes server-held material, but it cannot establish
-- destruction of customer-held decapsulation and recovery factors. Keep that
-- terminal state distinct from cryptographic shred.

PRAGMA foreign_keys = OFF;

BEGIN IMMEDIATE;

CREATE TABLE workspaces_v2 (
    id                   text PRIMARY KEY,
    status               text NOT NULL CHECK (status IN ('active', 'deleting', 'deleted', 'shredded')),
    kms_key_ref          text NOT NULL,
    audit_seq            integer NOT NULL DEFAULT 0,
    has_customer_key     integer NOT NULL DEFAULT 0,
    audit_retention_days integer NOT NULL DEFAULT 90,
    created_at           integer NOT NULL,
    deleting_at          integer,
    shredded_at          integer,
    delete_after         integer
);

INSERT INTO workspaces_v2 (
    id,
    status,
    kms_key_ref,
    audit_seq,
    has_customer_key,
    audit_retention_days,
    created_at,
    deleting_at,
    CASE
        WHEN status = 'shredded' AND EXISTS (
            SELECT 1 FROM workspace_keys k WHERE k.workspace_id = workspaces.id
        ) THEN NULL
        ELSE shredded_at
    END,
    delete_after
)
-- Requeue an old false shred claim. The normal poller appends tenant.deleted
-- and removes the stored customer key material through the audited path.
SELECT
    id,
    CASE
        WHEN status = 'shredded' AND EXISTS (
            SELECT 1 FROM workspace_keys k WHERE k.workspace_id = workspaces.id
        ) THEN 'deleting'
        ELSE status
    END,
    kms_key_ref,
    audit_seq,
    EXISTS (
        SELECT 1 FROM workspace_keys k WHERE k.workspace_id = workspaces.id
    ),
    audit_retention_days,
    created_at,
    deleting_at,
    shredded_at,
    CASE
        WHEN status = 'shredded' AND EXISTS (
            SELECT 1 FROM workspace_keys k WHERE k.workspace_id = workspaces.id
        ) THEN 0
        ELSE delete_after
    END
FROM workspaces;

DROP TABLE workspaces;
ALTER TABLE workspaces_v2 RENAME TO workspaces;

COMMIT;

PRAGMA foreign_keys = ON;
PRAGMA foreign_key_check;
