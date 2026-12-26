-- Activity names a return recorded under People: the person left and came back, so the departure stays.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L)',
        installed, 'people_return_recorded');

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_program_record_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_program_record_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_program_record_check CHECK (
             CASE WHEN kind = %L
                 THEN program_record IS NOT NULL AND jsonb_typeof(program_record) = ''object''
                 ELSE (%s)
             END)',
        'people_return_recorded', installed
    );
END $$;
