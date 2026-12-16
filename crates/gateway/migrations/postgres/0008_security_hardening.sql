-- Retain retired workspace keys across key rotation so pre-rotation E2E
-- ciphertexts remain readable under their original workspace_key_id.
ALTER TABLE workspace_keys DROP CONSTRAINT IF EXISTS workspace_keys_workspace_id_key;
ALTER TABLE workspace_keys ADD COLUMN active boolean NOT NULL DEFAULT true;
CREATE UNIQUE INDEX workspace_keys_active
    ON workspace_keys (workspace_id)
    WHERE active;

ALTER TABLE secret_versions ADD COLUMN workspace_key_id uuid;

-- Backfill pre-upgrade E2E secret versions with their workspace's active key
-- so rotating the workspace key later never strands pre-0008 ciphertexts.
UPDATE secret_versions
SET workspace_key_id = (
    SELECT wk.id
    FROM workspace_keys wk
    WHERE wk.workspace_id = secret_versions.workspace_id
      AND wk.active = true
    LIMIT 1
)
WHERE wrap_mode = 'e2e' AND workspace_key_id IS NULL;

ALTER TABLE secrets ADD COLUMN secret_format text NOT NULL DEFAULT 'raw';
ALTER TABLE byos_seats ADD COLUMN secret_format text NOT NULL DEFAULT 'raw';

-- Defense-in-depth Postgres Row-Level Security on all 15 tenant tables.
-- Uses `NULLIF(current_setting('app.workspace_id', true), '')::uuid` on both
-- sides so pooled connections after transaction-local `set_config` never raise
-- `22P02 invalid input syntax for type uuid: ""`. `FORCE ROW LEVEL SECURITY`
-- enforces the policy even for the table owner when using a non-superuser role.
ALTER TABLE kek_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE kek_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON kek_versions
    USING (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    )
    WITH CHECK (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    );

ALTER TABLE secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE secrets FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON secrets
    USING (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    )
    WITH CHECK (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    );

ALTER TABLE secret_delivery_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE secret_delivery_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON secret_delivery_policies
    USING (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR EXISTS (
            SELECT 1
            FROM secrets s
            WHERE s.id = secret_delivery_policies.secret_id
              AND s.workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
        )
    )
    WITH CHECK (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR EXISTS (
            SELECT 1
            FROM secrets s
            WHERE s.id = secret_delivery_policies.secret_id
              AND s.workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
        )
    );

ALTER TABLE secret_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE secret_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON secret_versions
    USING (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    )
    WITH CHECK (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    );

ALTER TABLE agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE agents FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON agents
    USING (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    )
    WITH CHECK (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    );

ALTER TABLE agent_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON agent_sessions
    USING (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    )
    WITH CHECK (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    );

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON audit_events
    USING (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    )
    WITH CHECK (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    );

ALTER TABLE audit_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_checkpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON audit_checkpoints
    USING (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    )
    WITH CHECK (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    );

ALTER TABLE workspace_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON workspace_keys
    USING (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    )
    WITH CHECK (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    );

ALTER TABLE recovery_recipients ENABLE ROW LEVEL SECURITY;
ALTER TABLE recovery_recipients FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON recovery_recipients
    USING (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    )
    WITH CHECK (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    );

ALTER TABLE byos_seats ENABLE ROW LEVEL SECURITY;
ALTER TABLE byos_seats FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON byos_seats
    USING (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    )
    WITH CHECK (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    );

ALTER TABLE workspace_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON workspace_credentials
    USING (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    )
    WITH CHECK (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    );

ALTER TABLE rewrap_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE rewrap_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON rewrap_jobs
    USING (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    )
    WITH CHECK (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    );

ALTER TABLE revoked_jtis ENABLE ROW LEVEL SECURITY;
ALTER TABLE revoked_jtis FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON revoked_jtis
    USING (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    )
    WITH CHECK (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    );

ALTER TABLE dpop_replay ENABLE ROW LEVEL SECURITY;
ALTER TABLE dpop_replay FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON dpop_replay
    USING (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    )
    WITH CHECK (
        NULLIF(current_setting('app.workspace_id', true), '') IS NULL
        OR workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    );
