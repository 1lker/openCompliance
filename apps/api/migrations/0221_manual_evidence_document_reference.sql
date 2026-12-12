-- Accept URLs, folder paths, and other single-line custodian locations in manual evidence and
-- evidence request submission references (up to 160 characters, trimmed, no control characters).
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
              AND pg_get_constraintdef(oid) LIKE '%document_reference%'
        LOOP
            EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', target, constraint_name);
        END LOOP;
    END LOOP;
END $$;

ALTER TABLE control_manual_evidence
    ADD CONSTRAINT control_manual_evidence_document_reference_check
    CHECK (
        length(document_reference) BETWEEN 1 AND 160
        AND document_reference = btrim(document_reference)
        AND document_reference !~ '[[:cntrl:]]'
    );

ALTER TABLE control_evidence_request_submissions
    ADD CONSTRAINT control_evidence_request_submissions_document_reference_check
    CHECK (
        length(document_reference) BETWEEN 1 AND 160
        AND document_reference = btrim(document_reference)
        AND document_reference !~ '[[:cntrl:]]'
    );
