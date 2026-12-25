-- Members are told when what they submitted is sent back to them for changes, and a tester when the fix of their
-- finding is verified and the retest can start.
DO $$
DECLARE
    c record;
BEGIN
    FOR c IN SELECT conrelid::regclass AS tbl, conname, pg_get_expr(conbin, conrelid) AS rule
        FROM pg_constraint
        WHERE (conrelid = 'notification_events'::regclass AND conname = 'notification_events_event_kind_check')
           OR (conrelid = 'in_app_notifications'::regclass AND conname = 'in_app_notifications_event_kind_check')
           OR (conrelid = 'notification_deliveries'::regclass AND conname = 'notification_deliveries_event_check')
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I, ADD CONSTRAINT %I
                        CHECK ((%s) OR %s IN (''returned_for_changes'', ''retest_ready''))',
            c.tbl, c.conname, c.conname, c.rule,
            CASE WHEN c.tbl = 'notification_deliveries'::regclass THEN 'event' ELSE 'event_kind' END);
    END LOOP;
END $$;
