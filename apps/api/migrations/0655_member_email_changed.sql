-- An administrator's change of a member's email is an activity event. It keeps no address.
-- Keep every installed event kind: extend the live constraint instead of restating a list.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
                    CHECK ((%s) OR kind = ''member_email_changed'')', installed);
END $$;
