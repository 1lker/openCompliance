-- Accounts in the asset inventory carry a person's email, name and organizational unit, in the
-- asset row and in its history. They are people records (PR.13): a people_records retention
-- rule deletes an account the given number of days after a sync last listed it, and a data
-- subject erasure deletes it by its `account_asset:<id>` record ID. Either one deletes the
-- account's history with it and leaves a digest tombstone. Repositories, devices and manual
-- systems are not people records and keep no retention date.
ALTER TABLE assets ADD COLUMN retention_due_at timestamptz;
CREATE INDEX assets_retention_due ON assets (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL;

-- Extend set_evidence_retention_due_at() (from 0191) with the asset inventory's accounts while
-- preserving all 15 existing branches verbatim.
CREATE OR REPLACE FUNCTION set_evidence_retention_due_at() RETURNS trigger AS $$
DECLARE
    days integer;
    target_class evidence_retention_class;
    anchor timestamptz;
BEGIN
    target_class := TG_ARGV[0]::evidence_retention_class;
    IF TG_TABLE_NAME = 'checks' THEN
        anchor := NEW.checked_at;
    ELSIF TG_TABLE_NAME = 'azure_devops_identities' THEN
        anchor := NEW.last_seen_at;
    ELSIF TG_TABLE_NAME = 'azure_devops_pr_authors' THEN
        anchor := NEW.updated_at;
    ELSIF TG_TABLE_NAME = 'bitbucket_workspace_identities' THEN
        anchor := NEW.last_seen_at;
    ELSIF TG_TABLE_NAME = 'gitlab_project_identities' THEN
        anchor := NEW.last_seen_at;
    ELSIF TG_TABLE_NAME = 'gitlab_observed_mrs' THEN
        anchor := NEW.updated_at;
    ELSIF TG_TABLE_NAME = 'gitlab_retrospective_approvals' THEN
        anchor := NEW.approved_at;
    ELSIF TG_TABLE_NAME = 'evidence_document_versions' THEN
        anchor := NEW.uploaded_at;
    ELSIF TG_TABLE_NAME = 'workspace_member_profiles' THEN
        anchor := NEW.deactivated_at;
    ELSIF TG_TABLE_NAME = 'google_admin_accounts' THEN
        anchor := NEW.read_at;
    ELSIF TG_TABLE_NAME = 'hr_rosters' THEN
        anchor := NEW.as_of;
    ELSIF TG_TABLE_NAME = 'access_events' THEN
        anchor := NEW.occurred_at;
    ELSIF TG_TABLE_NAME = 'training_completion_snapshots' THEN
        anchor := NEW.as_of;
    ELSIF TG_TABLE_NAME = 'people_joins_screening_imports' THEN
        anchor := NEW.imported_at;
    ELSIF TG_TABLE_NAME = 'people_joins_training_imports' THEN
        anchor := NEW.imported_at;
    ELSIF TG_TABLE_NAME = 'assets' THEN
        anchor := NEW.last_seen_at;
    END IF;

    IF anchor IS NULL THEN
        NEW.retention_due_at := NULL;
        RETURN NEW;
    END IF;

    PERFORM pg_advisory_xact_lock_shared(
        hashtextextended(
            'evidence-retention-rule:' || NEW.workspace_id || ':' || target_class::text,
            0
        )
    );

    SELECT retention_days INTO days
    FROM evidence_retention_rules
    WHERE workspace_id = NEW.workspace_id AND evidence_class = target_class;

    IF days IS NOT NULL THEN
        NEW.retention_due_at := anchor + make_interval(days => days);
    ELSE
        NEW.retention_due_at := NULL;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER assets_set_retention_due_at
    BEFORE INSERT OR UPDATE OF last_seen_at ON assets
    FOR EACH ROW WHEN (NEW.kind = 'account')
    EXECUTE FUNCTION set_evidence_retention_due_at('people_records');
