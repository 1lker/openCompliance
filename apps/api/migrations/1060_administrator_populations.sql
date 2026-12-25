-- The administrators of an Okta org and of a Microsoft Entra tenant join the populations an audit
-- team samples from (0433_audit_population_kinds.sql).
--
-- A run marks when it had read every administrator to the end of every list. Empty means that a
-- part was missing, and no population is built from such a run.
ALTER TABLE okta_runs ADD COLUMN administrators_read_at timestamptz;
ALTER TABLE entra_runs ADD COLUMN administrators_read_at timestamptz;

-- Okta receipts already say whether both parts were read. Entra evidence of earlier runs does not
-- say whether every role listing was, so an Entra list starts with the next run. They keep false
-- here, which tells such a run from a later one that missed a part.
ALTER TABLE entra_runs ADD COLUMN administrators_recorded boolean NOT NULL DEFAULT false;
ALTER TABLE entra_runs ALTER COLUMN administrators_recorded SET DEFAULT true;
UPDATE okta_runs SET administrators_read_at = finished_at
WHERE jsonb_typeof(receipt #> '{inputs,administrators}') = 'array'
  AND COALESCE(jsonb_typeof(receipt #> '{inputs,accountsError}'), 'null') = 'null';

CREATE INDEX okta_runs_administrators_read
    ON okta_runs (workspace_id, org, administrators_read_at)
    WHERE administrators_read_at IS NOT NULL;
CREATE INDEX entra_runs_administrators_read
    ON entra_runs (workspace_id, tenant_id, administrators_read_at)
    WHERE administrators_read_at IS NOT NULL;

-- The source names the org or tenant, so lists of two organizations are never versions of one.
ALTER TABLE audit_engagement_populations
    DROP CONSTRAINT audit_engagement_populations_source_check,
    ADD CONSTRAINT audit_engagement_populations_source_check CHECK (
        CASE kind
            WHEN 'github_merged_pull_requests' THEN source_key ~ '^repository:[1-9][0-9]{0,19}$'
            WHEN 'policy_acknowledgements' THEN source_key ~ '^policy_roster:[1-9][0-9]{0,18}$'
            WHEN 'check_exceptions' THEN source_key = 'check_exceptions'
            WHEN 'remediation_tasks' THEN source_key = 'remediation_tasks'
            WHEN 'administrator_accounts' THEN source_key = 'google_workspace'
                OR source_key ~ '^okta:[^[:space:]]{1,253}$'
                OR source_key ~ '^entra:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
            ELSE source_key = 'people_register'
        END);
