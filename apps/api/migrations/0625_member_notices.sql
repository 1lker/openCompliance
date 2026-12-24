-- Members are told when somebody replies in a comment thread they wrote in, and when a task they asked for is
-- finished.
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
                        CHECK ((%s) OR %s IN (''comment_reply'', ''requested_task_finished''))',
            c.tbl, c.conname, c.conname, c.rule,
            CASE WHEN c.tbl = 'notification_deliveries'::regclass THEN 'event' ELSE 'event_kind' END);
    END LOOP;
END $$;
