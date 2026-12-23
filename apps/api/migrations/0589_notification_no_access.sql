-- A message to a member who may no longer open its record is not sent; the delivery log says so.
-- Restate the list of reasons from the rule the database holds now, so entries other migrations
-- added stay.
DO $$
DECLARE
    rule text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT rule
        FROM pg_constraint
        WHERE conrelid = 'notification_deliveries'::regclass
          AND conname = 'notification_deliveries_failure_check';
    EXECUTE format('ALTER TABLE notification_deliveries
                    DROP CONSTRAINT notification_deliveries_failure_check,
                    ADD CONSTRAINT notification_deliveries_failure_check
                    CHECK ((%s) OR failure = ''no_access'')', rule);
END $$;
