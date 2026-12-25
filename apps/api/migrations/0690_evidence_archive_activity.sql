-- evidence_exported can now name what was exported when somebody takes the evidence of a framework or
-- of a control away as a ZIP: program_record is the framework, as for framework_activated, and
-- control_id with control_revision is the control. Exports of a check or an access review still name neither.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_program_record_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_program_record_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_program_record_check CHECK (
             CASE WHEN kind = %L AND program_record IS NOT NULL
                 THEN jsonb_typeof(program_record) = ''object'' AND control_id IS NULL
                      AND check_id IS NULL AND access_review_id IS NULL
                 ELSE (%s)
             END)',
        'evidence_exported', installed
    );
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_control_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_control_target_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_control_target_check CHECK (
             CASE WHEN kind = %L AND control_id IS NOT NULL
                 THEN control_revision IS NOT NULL AND control_revision > 0
                      AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL
                      AND audit_item_id IS NULL AND applicability_statement_id IS NULL AND access_review_id IS NULL
                 ELSE (%s)
             END)',
        'evidence_exported', installed
    );
END $$;
