-- Any active member whose role may contribute evidence can be asked for it, not only operators.
-- A reviewer returns or rejects a submission with a reason; a returned request takes a new
-- submission and every earlier one stays in the request's history. A submission may carry a
-- stored document version instead of a custodian reference. A request can be reassigned with a
-- reason, and the reassignment is kept.
--
-- A submission is not control evidence until a reviewer accepts it: it keeps what it proposes on
-- the request, and acceptance records the control evidence. An earlier submission that recorded
-- its control evidence when it was made, and that nobody accepted yet, gives that record back to
-- the request. Such a record was written in the same transaction as its submission, by the same
-- member, so both rows share their inserting transaction. A record that existed before, that an
-- engagement selected, or that another submission also names stays control evidence.
CREATE TEMPORARY TABLE pending_submission_evidence AS
SELECT submission.workspace_id, submission.control_id, submission.evidence_request_id,
       submission.manual_evidence_id
FROM control_evidence_request_submissions submission
JOIN control_manual_evidence evidence
  ON (evidence.workspace_id, evidence.control_id, evidence.id)
   = (submission.workspace_id, submission.control_id, submission.manual_evidence_id)
WHERE evidence.xmin = submission.xmin
  AND evidence.submitted_by_member_id = submission.submitted_by_member_id
  AND evidence.recorded_at <= submission.submitted_at
  AND NOT EXISTS (
      SELECT 1 FROM control_evidence_request_reviews review
      WHERE (review.workspace_id, review.control_id, review.evidence_request_id)
          = (submission.workspace_id, submission.control_id, submission.evidence_request_id))
  AND NOT EXISTS (
      SELECT 1 FROM audit_engagement_manual_evidence selected
      WHERE (selected.workspace_id, selected.control_id, selected.manual_evidence_id)
          = (evidence.workspace_id, evidence.control_id, evidence.id))
  AND NOT EXISTS (
      SELECT 1 FROM control_evidence_request_submissions other
      WHERE (other.workspace_id, other.control_id, other.manual_evidence_id)
          = (evidence.workspace_id, evidence.control_id, evidence.id)
        AND other.evidence_request_id <> submission.evidence_request_id);

ALTER TYPE control_evidence_request_status ADD VALUE 'returned';
ALTER TYPE control_evidence_request_review_kind ADD VALUE 'returned';
ALTER TYPE control_evidence_request_review_kind ADD VALUE 'rejected';

-- The submitter is checked against the assignee when the submission is made. The key that
-- tied every submission to the current assignee would block a reassignment after a return.
DO $$
DECLARE name text;
BEGIN
    FOR name IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'control_evidence_request_submissions'::regclass AND contype = 'f'
          AND confrelid = 'control_evidence_requests'::regclass
    LOOP
        EXECUTE format('ALTER TABLE control_evidence_request_submissions DROP CONSTRAINT %I', name);
    END LOOP;
END $$;

ALTER TABLE control_evidence_request_submissions
    ADD COLUMN attempt integer NOT NULL DEFAULT 1 CHECK (attempt > 0),
    ADD COLUMN document_id bigint,
    ADD COLUMN document_version integer,
    ADD COLUMN content_digest text,
    ADD CHECK (num_nonnulls(document_id, document_version, content_digest) IN (0, 3)),
    ADD COLUMN title text CHECK (length(title) BETWEEN 1 AND 160),
    ADD COLUMN document_reference text CHECK (document_reference ~ '^[A-Za-z0-9._-]{1,160}$'),
    ADD COLUMN document_digest text CHECK (document_digest ~ '^sha256:[0-9a-f]{64}$'),
    ADD COLUMN evidence_on date CHECK (evidence_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    ADD COLUMN covers_from date CHECK (covers_from BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    ADD COLUMN covers_to date CHECK (covers_to BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    ADD COLUMN valid_until date CHECK (valid_until BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    ALTER COLUMN manual_evidence_id DROP NOT NULL,
    DROP CONSTRAINT control_evidence_request_submissions_pkey,
    ADD PRIMARY KEY (workspace_id, control_id, evidence_request_id, attempt),
    ADD FOREIGN KEY (workspace_id, control_id, evidence_request_id, control_revision)
        REFERENCES control_evidence_requests (workspace_id, control_id, id, control_revision),
    ADD FOREIGN KEY (workspace_id, document_id, document_version, content_digest)
        REFERENCES evidence_document_versions (workspace_id, document_id, version, content_digest);

UPDATE control_evidence_request_submissions submission
SET title = evidence.title, document_reference = evidence.document_reference,
    document_digest = evidence.document_digest, evidence_on = evidence.evidence_on,
    covers_from = evidence.covers_from, covers_to = evidence.covers_to, valid_until = evidence.valid_until
FROM control_manual_evidence evidence
WHERE (evidence.workspace_id, evidence.control_id, evidence.id)
    = (submission.workspace_id, submission.control_id, submission.manual_evidence_id);

UPDATE control_evidence_request_submissions submission SET manual_evidence_id = NULL
FROM pending_submission_evidence pending
WHERE (pending.workspace_id, pending.control_id, pending.evidence_request_id)
    = (submission.workspace_id, submission.control_id, submission.evidence_request_id);

DELETE FROM control_manual_evidence evidence
USING pending_submission_evidence pending
WHERE (pending.workspace_id, pending.control_id, pending.manual_evidence_id)
    = (evidence.workspace_id, evidence.control_id, evidence.id);

DROP TABLE pending_submission_evidence;

-- What the submission proposes as evidence; the control evidence it became, if any, is named by
-- manual_evidence_id.
ALTER TABLE control_evidence_request_submissions
    ALTER COLUMN title SET NOT NULL,
    ALTER COLUMN document_reference SET NOT NULL,
    ALTER COLUMN document_digest SET NOT NULL,
    ALTER COLUMN evidence_on SET NOT NULL,
    ADD CHECK ((covers_from IS NULL) = (covers_to IS NULL)
               AND covers_from <= evidence_on AND evidence_on <= covers_to),
    ADD CHECK (valid_until >= evidence_on);

CREATE INDEX control_evidence_request_submissions_document
    ON control_evidence_request_submissions (workspace_id, document_id, document_version)
    WHERE document_id IS NOT NULL;

-- Only an acceptance names control evidence: the record the accepted submission became.
ALTER TABLE control_evidence_request_reviews
    ADD COLUMN attempt integer NOT NULL DEFAULT 1,
    ALTER COLUMN manual_evidence_id DROP NOT NULL,
    ADD CONSTRAINT control_evidence_request_reviews_acceptance_check
        CHECK ((decision IN ('accepted', 'follow_up_requested')) = (manual_evidence_id IS NOT NULL)),
    DROP CONSTRAINT control_evidence_request_reviews_pkey,
    ADD PRIMARY KEY (workspace_id, control_id, evidence_request_id, attempt),
    ADD FOREIGN KEY (workspace_id, control_id, evidence_request_id, attempt)
        REFERENCES control_evidence_request_submissions (workspace_id, control_id, evidence_request_id, attempt);

-- A file an assignee uploaded for a request belongs to that request: only it may be submitted
-- by an assignee who is not an operator.
CREATE TABLE control_evidence_request_documents (
    workspace_id text NOT NULL,
    control_id bigint NOT NULL,
    evidence_request_id bigint NOT NULL,
    document_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, document_id),
    FOREIGN KEY (workspace_id, control_id, evidence_request_id)
        REFERENCES control_evidence_requests (workspace_id, control_id, id),
    FOREIGN KEY (workspace_id, document_id) REFERENCES evidence_documents (workspace_id, id)
);

CREATE TABLE control_evidence_request_reassignments (
    workspace_id text NOT NULL,
    control_id bigint NOT NULL,
    evidence_request_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    from_member_id text NOT NULL,
    to_member_id text NOT NULL,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    reassigned_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    reassigned_by_member_id text NOT NULL,
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, control_id, evidence_request_id, id),
    UNIQUE (workspace_id, control_id, reassigned_by_member_id, request_id),
    FOREIGN KEY (workspace_id, control_id, evidence_request_id)
        REFERENCES control_evidence_requests (workspace_id, control_id, id),
    CHECK (from_member_id <> to_member_id)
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
    'handoff_signing_key_created', 'handoff_signing_key_rotated'
));

ALTER TABLE access_events DROP CONSTRAINT access_events_control_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_control_target_check CHECK (
    CASE WHEN kind IN ('control_created', 'control_revised', 'control_evidence_attached',
                      'control_manual_evidence_recorded', 'control_evidence_requested', 'control_evidence_submitted',
                      'control_evidence_submission_reviewed', 'control_evidence_request_reassigned')
    THEN control_id IS NOT NULL
         AND control_revision IS NOT NULL AND control_revision > 0
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND applicability_statement_id IS NULL
    ELSE control_id IS NULL AND control_revision IS NULL
    END
);
