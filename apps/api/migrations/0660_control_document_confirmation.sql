-- A control can change after a document was linked to it. A member who looked at the document again confirms that it
-- still fits: the pin keeps the control revision they confirmed it for, who did and when.
ALTER TABLE control_document_pins
    ADD COLUMN confirmed_control_revision integer CHECK (confirmed_control_revision > 0),
    ADD COLUMN confirmed_at timestamptz,
    ADD COLUMN confirmed_by_member_id text,
    ADD CONSTRAINT control_document_pins_confirmation_check
        CHECK (num_nonnulls(confirmed_control_revision, confirmed_at, confirmed_by_member_id) IN (0, 3));

-- control_evidence_confirmed: audit_item_id is 'document:<pin>'.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L)',
        installed, 'control_evidence_confirmed'
    );
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_control_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_control_target_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_control_target_check CHECK (
             CASE WHEN kind = %L
                 THEN control_id IS NOT NULL AND control_revision IS NOT NULL AND control_revision > 0
                      AND audit_item_id IS NOT NULL AND audit_item_id ~ ''^document:[1-9][0-9]*$''
                      AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL
                      AND applicability_statement_id IS NULL
                 ELSE (%s)
             END)',
        'control_evidence_confirmed', installed
    );
END $$;
