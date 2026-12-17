-- The two histories have independent version sequences. Keep the type as well
-- as the version id even after the engagement selection is withdrawn.
ALTER TABLE access_events ADD COLUMN privacy_assessment_kind text
    CHECK (privacy_assessment_kind IN ('dpia', 'transfer'));

DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L))',
        previous_check, 'audit_privacy_assessment_selected', 'audit_privacy_assessment_withdrawn'
    );
END $$;
