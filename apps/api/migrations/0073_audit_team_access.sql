-- Audit team access: several reviewers with one lead, an access window, release of the
-- selections to the audit team, completion and the logged changes to the window.

ALTER TABLE audit_engagements
    ALTER COLUMN reviewer_member_id DROP NOT NULL,
    ADD COLUMN access_starts_on date,
    ADD COLUMN access_ends_on date,
    ADD COLUMN released_at timestamptz,
    ADD COLUMN released_by_member_id text,
    ADD COLUMN completed_at timestamptz,
    ADD COLUMN completed_by_member_id text,
    ADD CONSTRAINT audit_engagements_access_window CHECK (
        (access_starts_on IS NULL) = (access_ends_on IS NULL)
        AND (access_starts_on IS NULL OR (
            access_starts_on >= DATE '0001-01-01' AND access_starts_on <= access_ends_on
            AND access_ends_on <= DATE '9999-12-31'
        ))
    ),
    ADD CONSTRAINT audit_engagements_release CHECK ((released_at IS NULL) = (released_by_member_id IS NULL)),
    ADD CONSTRAINT audit_engagements_completion CHECK ((completed_at IS NULL) = (completed_by_member_id IS NULL));

-- Engagements created before this migration were visible to their reviewer from creation and
-- had no end date. They stay released with no window, so no reviewer gains or loses access.
UPDATE audit_engagements SET released_at = created_at, released_by_member_id = created_by_member_id;

ALTER TABLE audit_engagement_reviewers
    DROP CONSTRAINT audit_engagement_reviewers_pkey,
    ADD PRIMARY KEY (workspace_id, engagement_id, member_id),
    ADD COLUMN lead boolean NOT NULL DEFAULT false,
    ADD COLUMN invited_by_member_id text,
    ADD COLUMN invited_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    ADD COLUMN removed_by_member_id text,
    ADD COLUMN removed_at timestamptz,
    ADD CONSTRAINT audit_engagement_reviewers_removal CHECK ((removed_at IS NULL) = (removed_by_member_id IS NULL));

-- The single reviewer of an existing engagement becomes its lead, invited when it was created.
UPDATE audit_engagement_reviewers r
SET lead = true, invited_by_member_id = e.created_by_member_id, invited_at = e.created_at
FROM audit_engagements e
WHERE e.workspace_id = r.workspace_id AND e.id = r.engagement_id;

CREATE UNIQUE INDEX audit_engagement_reviewers_one_lead
    ON audit_engagement_reviewers (workspace_id, engagement_id)
    WHERE lead AND removed_at IS NULL;

CREATE TABLE audit_engagement_access_changes (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    kind text NOT NULL CHECK (kind IN ('extended', 'reopened')),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    previous_ends_on date,
    ends_on date,
    member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, engagement_id, id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    CHECK (kind <> 'extended' OR (ends_on IS NOT NULL AND previous_ends_on IS NOT NULL AND ends_on > previous_ends_on))
);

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
    'policy_revision_recorded', 'policy_revision_reviewed', 'policy_revision_published',
    'policy_acknowledgement_assigned', 'policy_acknowledged',
    'member_added', 'member_role_changed', 'example_role_switched',
    'document_uploaded', 'document_downloaded', 'document_access_denied',
    'check_draft_generated', 'check_draft_edited', 'check_draft_approved', 'check_draft_dismissed',
    'connector_scope_changed', 'connector_secret_rotated', 'connector_disconnected', 'connector_reconnected',
    'audit_reviewer_invited', 'audit_reviewer_removed', 'audit_engagement_released',
    'audit_access_extended', 'audit_engagement_completed', 'audit_engagement_reopened'
));
