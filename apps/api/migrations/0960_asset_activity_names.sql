-- Activity names the asset an event is about: program_record is {"id": text}, and the name is read from the asset
-- when Activity is read, so a deleted account leaves no email behind. Events recorded before this have none and keep reading as they did.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_program_record_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_program_record_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_program_record_check CHECK (
             CASE WHEN kind IN (%s)
                 THEN program_record IS NULL OR jsonb_typeof(program_record) = ''object''
                 ELSE (%s)
             END)',
        (SELECT string_agg(quote_literal(kind), ', ') FROM unnest(ARRAY[
            'asset_recorded', 'asset_updated', 'asset_retired', 'asset_left_out_of_tests', 'asset_tested_again'
        ]) kind),
        installed
    );
END $$;
