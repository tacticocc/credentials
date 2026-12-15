ALTER TABLE workspace_keys ADD COLUMN kem_suite text NOT NULL DEFAULT 'xwing-768';
ALTER TABLE recovery_recipients ADD COLUMN kem_suite text;
ALTER TABLE audit_checkpoints ADD COLUMN pq_alg text;
ALTER TABLE audit_checkpoints ADD COLUMN pq_signature bytea;
