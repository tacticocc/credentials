-- End-to-end deletion removes server-held material, but it cannot establish
-- destruction of customer-held decapsulation and recovery factors. Keep that
-- terminal state distinct from cryptographic shred.

ALTER TABLE workspaces
    ADD COLUMN has_customer_key boolean NOT NULL DEFAULT false;

UPDATE workspaces
   SET has_customer_key = true
 WHERE EXISTS (
    SELECT 1 FROM workspace_keys k WHERE k.workspace_id = workspaces.id
 );

ALTER TABLE workspaces DROP CONSTRAINT workspaces_status_check;
ALTER TABLE workspaces ADD CONSTRAINT workspaces_status_check
    CHECK (status IN ('active', 'deleting', 'deleted', 'shredded'));

-- Requeue an old false shred claim. The normal poller appends tenant.deleted
-- and removes the stored customer key material through the audited path.
UPDATE workspaces
   SET status = 'deleting', shredded_at = NULL, delete_after = 0
 WHERE status = 'shredded' AND has_customer_key = true;
