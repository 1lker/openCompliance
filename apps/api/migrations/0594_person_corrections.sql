-- Correcting a person who was added by hand keeps the details before and after with its activity
-- event: {"personId": text, "previous": {displayName, email, department}, "new": {the same}}.
ALTER TABLE access_events ADD COLUMN person_change jsonb,
    ADD CONSTRAINT access_events_person_change_check CHECK (
        CASE WHEN kind = 'people_person_corrected'
            THEN person_change IS NOT NULL AND jsonb_typeof(person_change) = 'object'
            ELSE person_change IS NULL
        END
    );

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L)',
        installed, 'people_person_corrected'
    );
END $$;
