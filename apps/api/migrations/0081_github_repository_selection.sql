-- Every repository a GitHub App installation reaches, by GitHub's immutable numeric ID, with
-- the decision recorded for it: selected and mapped to a program scope entry, or out of scope
-- with a reason, the operator who decided and when. A repository with neither is not covered.
-- A selection made when a deployment that collected one configured repository was upgraded
-- has no deciding member and no scope entry yet.
CREATE TABLE github_repositories (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    installation_id numeric(20, 0) NOT NULL CHECK (installation_id BETWEEN 1 AND 18446744073709551615),
    repository_id numeric(20, 0) NOT NULL CHECK (repository_id BETWEEN 1 AND 18446744073709551615),
    full_name text NOT NULL CHECK (length(full_name) BETWEEN 3 AND 256 AND full_name ~ '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'),
    -- Whether the last verification listed it among the installation's repositories.
    accessible boolean NOT NULL,
    archived boolean NOT NULL DEFAULT false,
    observed_at timestamptz CHECK (isfinite(observed_at)),
    decision text CHECK (decision IN ('selected', 'out_of_scope')),
    scope_entry_id bigint,
    reason text CHECK (length(reason) BETWEEN 1 AND 1000),
    -- The name the repository had when it was decided, to show a later rename or transfer.
    decided_name text,
    decided_by_member_id text,
    decided_at timestamptz CHECK (isfinite(decided_at)),
    PRIMARY KEY (workspace_id, installation_id, repository_id),
    FOREIGN KEY (workspace_id, scope_entry_id) REFERENCES program_scope_entries (workspace_id, id),
    CHECK ((decision IS NULL) = (decided_at IS NULL)),
    CHECK ((decision IS NULL) = (decided_name IS NULL)),
    CHECK (decision IS NOT NULL OR (scope_entry_id IS NULL AND reason IS NULL AND decided_by_member_id IS NULL)),
    CHECK (decision IS DISTINCT FROM 'out_of_scope'
        OR (reason IS NOT NULL AND scope_entry_id IS NULL AND decided_by_member_id IS NOT NULL)),
    CHECK (decision IS DISTINCT FROM 'selected'
        OR (reason IS NULL AND (decided_by_member_id IS NULL) = (scope_entry_id IS NULL)))
);

CREATE INDEX github_repositories_selected ON github_repositories (workspace_id, installation_id)
    WHERE decision = 'selected';

-- Every name a repository was seen under. A rename adds a name and never a new repository.
CREATE TABLE github_repository_names (
    workspace_id text NOT NULL,
    installation_id numeric(20, 0) NOT NULL,
    repository_id numeric(20, 0) NOT NULL,
    full_name text NOT NULL,
    first_seen_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, installation_id, repository_id, full_name),
    FOREIGN KEY (workspace_id, installation_id, repository_id)
        REFERENCES github_repositories (workspace_id, installation_id, repository_id)
);

-- The schedule is the workspace's job clock: one job collects every selected repository in
-- turn. The repository a schedule was configured for before this version names the
-- repository an upgraded deployment keeps collecting.
ALTER TABLE github_check_schedules ALTER COLUMN repository_id DROP NOT NULL;

ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
ALTER TABLE access_events ADD CHECK (kind IN (
    'access_issued', 'access_revoked', 'signed_in', 'signed_out',
    'evidence_read', 'evidence_exported', 'oidc_identity_linked',
    'github_evidence_captured', 'github_window_collected', 'github_schedule_configured',
    'github_remediation_assigned', 'github_remediation_verified',
    'review_read', 'review_disposition_recorded', 'review_follow_up_opened',
    'review_follow_up_responded', 'review_follow_up_resolved',
    'external_finding_read', 'external_finding_created', 'external_report_recorded',
    'audit_engagement_read', 'audit_engagement_created', 'audit_engagement_revoked',
    'audit_check_read', 'audit_report_read', 'audit_feedback_read', 'audit_feedback_recorded',
    'audit_handoff_exported', 'audit_manual_evidence_read',
    'control_created', 'control_revised', 'control_evidence_attached', 'control_manual_evidence_recorded',
    'applicability_statement_exported', 'audit_applicability_statement_read',
    'check_exception_proposed', 'check_exception_approved', 'check_exception_rejected', 'check_exception_retest_linked', 'audit_github_window_sample_pinned',
    'control_evidence_requested', 'control_evidence_submitted', 'control_evidence_submission_reviewed',
    'control_evidence_request_reassigned',
    'policy_revision_recorded', 'policy_revision_reviewed', 'policy_revision_published',
    'policy_acknowledgement_assigned', 'policy_acknowledged',
    'member_added', 'member_role_changed', 'example_role_switched',
    'document_uploaded', 'document_downloaded', 'document_access_denied',
    'check_draft_generated', 'check_draft_edited', 'check_draft_approved', 'check_draft_dismissed',
    'connector_scope_changed', 'connector_secret_rotated', 'connector_disconnected', 'connector_reconnected',
    'audit_reviewer_invited', 'audit_reviewer_removed', 'audit_engagement_released',
    'audit_access_extended', 'audit_engagement_completed', 'audit_engagement_reopened',
    'external_report_file_downloaded',
    'audit_vendor_read', 'audit_vendor_revisions_read',
    'handoff_signing_key_created', 'handoff_signing_key_rotated',
    'github_repository_selected', 'github_repository_out_of_scope'
));

-- Each repository decision's Activity entry names the repository by its ID.
ALTER TABLE access_events ADD COLUMN github_repository_id numeric(20, 0)
    CHECK (github_repository_id BETWEEN 1 AND 18446744073709551615);
ALTER TABLE access_events ADD CONSTRAINT access_events_github_repository_target_check CHECK (
    (kind IN ('github_repository_selected', 'github_repository_out_of_scope'))
    = (github_repository_id IS NOT NULL)
);

-- A workspace may have no GitHub repository selected yet, so the GitHub selection the
-- inventory shows may be empty. Every other provider still names at least one resource.
ALTER TABLE connector_inventory DROP CONSTRAINT connector_inventory_resources_check;
ALTER TABLE connector_inventory ADD CONSTRAINT connector_inventory_resources_check
    CHECK (provider = 'github' OR cardinality(resources) > 0);
