-- More kinds of population an audit team samples from (0257_audit_populations.sql): the people
-- on a policy acknowledgement roster frozen for the engagement, check exceptions proposed in the
-- period, remediation tasks opened in the period, and the administrator accounts Google Workspace
-- held when the directory was last read in full.
--
-- Only the lists of allowed kinds and sources grow. Rows, draws and samples stay append-only and a
-- generated population stays frozen. The three checks that name kinds or sources are found by
-- their definition, because 0257 left them unnamed.
DO $$
DECLARE
    constraint_name text;
BEGIN
    FOR constraint_name IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'audit_engagement_populations'::regclass AND contype = 'c'
          AND (pg_get_constraintdef(oid) LIKE '%github_merged_pull_requests%'
               OR pg_get_constraintdef(oid) LIKE '%people_register%')
    LOOP
        EXECUTE format('ALTER TABLE audit_engagement_populations DROP CONSTRAINT %I', constraint_name);
    END LOOP;
END
$$;

ALTER TABLE audit_engagement_populations
    ADD CONSTRAINT audit_engagement_populations_kind_check CHECK (kind IN (
        'github_merged_pull_requests', 'people_joined', 'people_left', 'policy_acknowledgements',
        'check_exceptions', 'remediation_tasks', 'administrator_accounts')),
    -- The source within the kind. A policy roster is named by its ID in
    -- audit_engagement_policy_rosters.
    ADD CONSTRAINT audit_engagement_populations_source_check CHECK (
        CASE kind
            WHEN 'github_merged_pull_requests' THEN source_key ~ '^repository:[1-9][0-9]{0,19}$'
            WHEN 'policy_acknowledgements' THEN source_key ~ '^policy_roster:[1-9][0-9]{0,18}$'
            WHEN 'check_exceptions' THEN source_key = 'check_exceptions'
            WHEN 'remediation_tasks' THEN source_key = 'remediation_tasks'
            WHEN 'administrator_accounts' THEN source_key = 'google_workspace'
            ELSE source_key = 'people_register'
        END);
