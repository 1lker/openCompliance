-- The reviewer of an access review is told when it is theirs, and again when its due date passed
-- while accounts are still open. Restate each event list from the rule the database holds now, so
-- lists other migrations extended keep their entries.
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
                        CHECK ((%s) OR %s IN (''access_review_assigned'', ''access_review_overdue''))',
            c.tbl, c.conname, c.conname, c.rule,
            CASE WHEN c.tbl = 'notification_deliveries'::regclass THEN 'event' ELSE 'event_kind' END);
    END LOOP;
END $$;

-- The overdue sweep reads the open reviews of every workspace by due date.
CREATE INDEX access_reviews_open_by_due ON access_reviews (due_on) WHERE signed_off_at IS NULL;
