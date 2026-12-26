-- An approved change that will never be carried out ends as "not carried out", with who ended it,
-- when and why in the columns a closed change uses. It never has an implementation.
ALTER TYPE change_record_state ADD VALUE 'not_carried_out' BEFORE 'rejected';

-- Compared as text: a value added to a type cannot be used before its migration commits.
ALTER TABLE change_records ADD CONSTRAINT change_records_not_carried_out_check CHECK (
    state::text <> 'not_carried_out'
    OR (closed_at IS NOT NULL AND closure_note IS NOT NULL
        AND implemented_at IS NULL AND actual_at IS NULL AND outcome IS NULL)
);

-- Each list is extended from the constraint as it stands, so this migration does not depend on
-- which other migrations ran before it.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check FROM pg_constraint
        WHERE conrelid = 'change_record_history'::regclass AND conname = 'change_record_history_action_check';
    ALTER TABLE change_record_history DROP CONSTRAINT change_record_history_action_check;
    EXECUTE format('ALTER TABLE change_record_history ADD CONSTRAINT change_record_history_action_check CHECK ((%s) OR action = %L)',
        previous_check, 'not_carried_out');

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check FROM pg_constraint
        WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L)',
        previous_check, 'change_record_not_carried_out');
END $$;
