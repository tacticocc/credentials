-- Retain retired workspace keys across key rotation so pre-rotation E2E
-- ciphertexts remain readable under their original workspace_key_id.
ALTER TABLE workspace_keys DROP CONSTRAINT IF EXISTS workspace_keys_workspace_id_key;
ALTER TABLE workspace_keys ADD COLUMN active boolean NOT NULL DEFAULT true;
CREATE UNIQUE INDEX workspace_keys_active
    ON workspace_keys (workspace_id)
    WHERE active;

ALTER TABLE secret_versions ADD COLUMN workspace_key_id uuid;
ALTER TABLE secrets ADD COLUMN secret_format text NOT NULL DEFAULT 'raw';
ALTER TABLE byos_seats ADD COLUMN secret_format text NOT NULL DEFAULT 'raw';

-- Defense-in-depth Postgres Row-Level Security on tenant tables.
-- When a connection sets `SET LOCAL app.workspace_id = '<uuid>'`, only rows
-- belonging to that workspace are visible or mutable. When unset (empty/NULL),
-- single-role gateway queries continue to operate normally.
ALTER TABLE kek_versions ENABLE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON kek_versions
    USING (NULLIF(current_setting('app.workspace_id', true), '') IS NULL
           OR workspace_id = current_setting('app.workspace_id', true)::uuid);

ALTER TABLE secrets ENABLE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON secrets
    USING (NULLIF(current_setting('app.workspace_id', true), '') IS NULL
           OR workspace_id = current_setting('app.workspace_id', true)::uuid);

ALTER TABLE secret_versions ENABLE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON secret_versions
    USING (NULLIF(current_setting('app.workspace_id', true), '') IS NULL
           OR workspace_id = current_setting('app.workspace_id', true)::uuid);

ALTER TABLE agents ENABLE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON agents
    USING (NULLIF(current_setting('app.workspace_id', true), '') IS NULL
           OR workspace_id = current_setting('app.workspace_id', true)::uuid);

ALTER TABLE agent_sessions ENABLE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON agent_sessions
    USING (NULLIF(current_setting('app.workspace_id', true), '') IS NULL
           OR workspace_id = current_setting('app.workspace_id', true)::uuid);

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON audit_events
    USING (NULLIF(current_setting('app.workspace_id', true), '') IS NULL
           OR workspace_id = current_setting('app.workspace_id', true)::uuid);

ALTER TABLE audit_checkpoints ENABLE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON audit_checkpoints
    USING (NULLIF(current_setting('app.workspace_id', true), '') IS NULL
           OR workspace_id = current_setting('app.workspace_id', true)::uuid);

ALTER TABLE workspace_keys ENABLE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON workspace_keys
    USING (NULLIF(current_setting('app.workspace_id', true), '') IS NULL
           OR workspace_id = current_setting('app.workspace_id', true)::uuid);

ALTER TABLE recovery_recipients ENABLE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON recovery_recipients
    USING (NULLIF(current_setting('app.workspace_id', true), '') IS NULL
           OR workspace_id = current_setting('app.workspace_id', true)::uuid);

ALTER TABLE byos_seats ENABLE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON byos_seats
    USING (NULLIF(current_setting('app.workspace_id', true), '') IS NULL
           OR workspace_id = current_setting('app.workspace_id', true)::uuid);
