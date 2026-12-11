-- Audit engagement evidence kinds:
--   1. Allow `audit_engagement_document_versions` to hold both control document pins and
--      evidence-request uploaded document versions through one shared table, download route,
--      withdrawal flow, retention hold, redaction flow, and signed handoff pipeline.
--   2. Add `audit_engagement_controls` to pin control register records at their exact revision.
--   3. Extend `audit_engagement_feedback` so every pinned evidence kind takes reviewer
--      dispositions and follow-ups from one ledger (including document versions / evidence-request
--      uploads, control revisions, manual evidence dispositions, risks, applicability statements,
--      and retained Prowler results).

-- 1. Evidence-request uploaded document versions share `audit_engagement_document_versions`.
ALTER TABLE control_evidence_request_submissions
    ADD CONSTRAINT control_evidence_request_submissions_document_key
    UNIQUE (
        workspace_id,
        control_id,
        evidence_request_id,
        attempt,
        document_id,
        document_version,
        content_digest
    );

ALTER TABLE audit_engagement_document_versions
    DROP CONSTRAINT audit_engagement_document_versions_pkey;

ALTER TABLE audit_engagement_document_versions
    ALTER COLUMN pin_id DROP NOT NULL,
    ADD COLUMN evidence_request_id bigint,
    ADD COLUMN submission_attempt integer CHECK (submission_attempt IS NULL OR submission_attempt > 0),
    ADD PRIMARY KEY (workspace_id, engagement_id, document_id, document_version),
    ADD CONSTRAINT audit_engagement_document_versions_source_exactly_one CHECK (
        (pin_id IS NOT NULL AND evidence_request_id IS NULL AND submission_attempt IS NULL)
        OR (pin_id IS NULL AND evidence_request_id IS NOT NULL AND submission_attempt IS NOT NULL)
    ),
    ADD FOREIGN KEY (
        workspace_id,
        control_id,
        evidence_request_id,
        submission_attempt,
        document_id,
        document_version,
        content_digest
    ) REFERENCES control_evidence_request_submissions (
        workspace_id,
        control_id,
        evidence_request_id,
        attempt,
        document_id,
        document_version,
        content_digest
    );

-- 2. Pinned control records at their exact revision.
CREATE TABLE audit_engagement_controls (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    control_id bigint NOT NULL,
    control_revision integer NOT NULL CHECK (control_revision > 0),
    later_control_revision integer GENERATED ALWAYS AS (NULLIF(control_revision, 1)) STORED,
    selected_by_member_id text NOT NULL,
    selected_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(selected_at)),
    PRIMARY KEY (workspace_id, engagement_id, control_id),
    UNIQUE (workspace_id, engagement_id, control_id, control_revision),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id, later_control_revision)
        REFERENCES program_control_revisions (workspace_id, control_id, revision)
);

-- 3. Composite keys for feedback target foreign keys on existing selection tables.
ALTER TABLE audit_engagement_risks
    ADD CONSTRAINT audit_engagement_risks_revision_key
    UNIQUE (workspace_id, engagement_id, risk_id, risk_revision);

ALTER TABLE audit_engagement_prowler_evidence
    ADD CONSTRAINT audit_engagement_prowler_evidence_revision_key
    UNIQUE (workspace_id, engagement_id, control_id, prowler_evidence_id, control_revision);

-- 4. Extend `audit_engagement_feedback` to allow dispositions on manual evidence and both
--    dispositions and follow-ups on document versions (including evidence-request uploads),
--    control revisions, risks, applicability statements, and retained Prowler results.
DO $$
DECLARE
    constraint_name text;
BEGIN
    SELECT conname INTO constraint_name
    FROM pg_constraint
    WHERE conrelid = 'audit_engagement_feedback'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%manual_evidence_id IS NULL%'
      AND pg_get_constraintdef(oid) LIKE '%disposition%';
    IF constraint_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE audit_engagement_feedback DROP CONSTRAINT %I', constraint_name);
    END IF;
END $$;

ALTER TABLE audit_engagement_feedback
    DROP CONSTRAINT audit_engagement_feedback_target_exactly_one,
    ADD COLUMN document_id bigint,
    ADD COLUMN document_version integer CHECK (document_version IS NULL OR document_version > 0),
    ADD COLUMN pinned_control_id bigint,
    ADD COLUMN pinned_control_revision integer
        CHECK (pinned_control_revision IS NULL OR pinned_control_revision > 0),
    ADD COLUMN risk_id bigint,
    ADD COLUMN risk_revision integer CHECK (risk_revision IS NULL OR risk_revision > 0),
    ADD COLUMN applicability_statement_id bigint,
    ADD COLUMN prowler_control_id bigint,
    ADD COLUMN prowler_evidence_id bigint,
    ADD COLUMN prowler_control_revision integer
        CHECK (prowler_control_revision IS NULL OR prowler_control_revision > 0),
    ADD CONSTRAINT audit_engagement_feedback_document_pair
        CHECK ((document_id IS NULL) = (document_version IS NULL)),
    ADD CONSTRAINT audit_engagement_feedback_pinned_control_pair
        CHECK ((pinned_control_id IS NULL) = (pinned_control_revision IS NULL)),
    ADD CONSTRAINT audit_engagement_feedback_risk_pair
        CHECK ((risk_id IS NULL) = (risk_revision IS NULL)),
    ADD CONSTRAINT audit_engagement_feedback_prowler_triple
        CHECK (num_nonnulls(prowler_control_id, prowler_evidence_id, prowler_control_revision) IN (0, 3)),
    ADD CONSTRAINT audit_engagement_feedback_target_exactly_one
        CHECK (num_nonnulls(
            check_id, finding_id, manual_evidence_id, policy_id, policy_roster_id,
            iso27001_soa_version_id, risk_snapshot_id,
            document_id, pinned_control_id, risk_id, applicability_statement_id, prowler_evidence_id
        ) = 1),
    ADD FOREIGN KEY (workspace_id, engagement_id, document_id, document_version)
        REFERENCES audit_engagement_document_versions (workspace_id, engagement_id, document_id, document_version),
    ADD FOREIGN KEY (workspace_id, engagement_id, pinned_control_id, pinned_control_revision)
        REFERENCES audit_engagement_controls (workspace_id, engagement_id, control_id, control_revision),
    ADD FOREIGN KEY (workspace_id, engagement_id, risk_id, risk_revision)
        REFERENCES audit_engagement_risks (workspace_id, engagement_id, risk_id, risk_revision),
    ADD FOREIGN KEY (workspace_id, engagement_id, applicability_statement_id)
        REFERENCES audit_engagement_applicability_statements (workspace_id, engagement_id, statement_id),
    ADD FOREIGN KEY (workspace_id, engagement_id, prowler_control_id, prowler_evidence_id, prowler_control_revision)
        REFERENCES audit_engagement_prowler_evidence (workspace_id, engagement_id, control_id, prowler_evidence_id, control_revision);

CREATE INDEX audit_feedback_document_version
    ON audit_engagement_feedback (workspace_id, engagement_id, document_id, document_version)
    WHERE document_id IS NOT NULL;

CREATE INDEX audit_feedback_pinned_control
    ON audit_engagement_feedback (workspace_id, engagement_id, pinned_control_id, pinned_control_revision)
    WHERE pinned_control_id IS NOT NULL;

CREATE INDEX audit_feedback_risk
    ON audit_engagement_feedback (workspace_id, engagement_id, risk_id, risk_revision)
    WHERE risk_id IS NOT NULL;

CREATE INDEX audit_feedback_applicability_statement
    ON audit_engagement_feedback (workspace_id, engagement_id, applicability_statement_id)
    WHERE applicability_statement_id IS NOT NULL;

CREATE INDEX audit_feedback_prowler_evidence
    ON audit_engagement_feedback (workspace_id, engagement_id, prowler_control_id, prowler_evidence_id, prowler_control_revision)
    WHERE prowler_evidence_id IS NOT NULL;
