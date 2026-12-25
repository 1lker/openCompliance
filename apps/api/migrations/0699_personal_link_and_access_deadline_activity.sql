-- Activity says who copied a person's link to acknowledge a policy, and who changed the days in which a leaver's access
-- has to end.
DO $$
DECLARE
    c record;
    linked constant text := $sql$kind = 'people_acknowledgement_link_issued'$sql$;
    deadline constant text := $sql$kind = 'offboarding_removal_days_changed'$sql$;
BEGIN
    FOR c IN SELECT conname, pg_get_expr(conbin, conrelid) AS installed FROM pg_constraint
        WHERE conrelid = 'access_events'::regclass
          AND conname IN ('access_events_kind_check', 'access_events_policy_target_check',
                          'access_events_program_record_check')
    LOOP
        EXECUTE format('ALTER TABLE access_events DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK (%s)', c.conname, c.conname,
            CASE c.conname
                WHEN 'access_events_kind_check' THEN format('(%s) OR %s OR %s', c.installed, linked, deadline)
                WHEN 'access_events_policy_target_check' THEN format(
                    'CASE WHEN %s THEN policy_id IS NOT NULL AND policy_revision > 0 AND policy_revision IS NOT NULL
                     ELSE %s END', linked, c.installed)
                ELSE format(
                    'CASE WHEN %s OR %s THEN program_record IS NOT NULL AND jsonb_typeof(program_record) = ''object''
                     ELSE %s END', linked, deadline, c.installed)
            END);
    END LOOP;
END $$;
