-- Accept URLs, folder paths, and other single-line custodian locations in manual evidence and
-- evidence request submission references (up to 160 characters, trimmed, no control characters),
-- and make the SHA-256 document checksum optional on external document references (and on audit
-- engagement feedback pinned to manual evidence with no checksum).
DO $$
DECLARE
    target regclass;
    constraint_name text;
BEGIN
    FOREACH target IN ARRAY ARRAY[
        'control_manual_evidence'::regclass,
        'control_evidence_request_submissions'::regclass
    ] LOOP
        FOR constraint_name IN
            SELECT conname FROM pg_constraint
            WHERE conrelid = target
              AND contype = 'c'
              AND (
                  pg_get_constraintdef(oid) LIKE '%document_reference%'
                  OR pg_get_constraintdef(oid) LIKE '%document_digest%'
              )
        LOOP
            EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', target, constraint_name);
        END LOOP;
    END LOOP;

    FOR constraint_name IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'audit_engagement_feedback'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) LIKE '%manual_document_digest%'
    LOOP
        EXECUTE format('ALTER TABLE audit_engagement_feedback DROP CONSTRAINT %I', constraint_name);
    END LOOP;
END $$;

ALTER TABLE control_manual_evidence
    ALTER COLUMN document_digest DROP NOT NULL,
    ADD CONSTRAINT control_manual_evidence_document_reference_check
    CHECK (
        length(document_reference) BETWEEN 1 AND 160
        AND document_reference = btrim(document_reference)
        AND document_reference !~ '[[:cntrl:]]'
    ),
    ADD CONSTRAINT control_manual_evidence_document_digest_check
    CHECK (document_digest IS NULL OR document_digest ~ '^sha256:[0-9a-f]{64}$');

ALTER TABLE control_evidence_request_submissions
    ALTER COLUMN document_digest DROP NOT NULL,
    ADD CONSTRAINT control_evidence_request_submissions_document_reference_check
    CHECK (
        length(document_reference) BETWEEN 1 AND 160
        AND document_reference = btrim(document_reference)
        AND document_reference !~ '[[:cntrl:]]'
    ),
    ADD CONSTRAINT control_evidence_request_submissions_document_digest_check
    CHECK (document_digest IS NULL OR document_digest ~ '^sha256:[0-9a-f]{64}$'),
    ADD CONSTRAINT control_evidence_request_submissions_stored_digest_check
    CHECK (document_id IS NULL OR document_digest IS NOT NULL);

ALTER TABLE audit_engagement_feedback
    ADD CONSTRAINT audit_engagement_feedback_manual_document_digest_check
    CHECK (manual_document_digest IS NULL OR manual_document_digest ~ '^sha256:[0-9a-f]{64}$'),
    ADD CONSTRAINT audit_engagement_feedback_manual_target_check
    CHECK (
        num_nonnulls(control_id, manual_evidence_id, manual_control_revision) IN (0, 3)
        AND (manual_document_digest IS NULL OR manual_evidence_id IS NOT NULL)
    );
