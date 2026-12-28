-- A member's own notices can reach them as a direct Slack message, sent by a Slack app the
-- workspace's administrator created for it. Its bot token is separate from the read-only Slack
-- connector and is sealed with Purpose::NotificationSlackToken, AAD '{workspace_id}\0slack-messages'.
CREATE TABLE workspace_slack_messages (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    team_id text NOT NULL CHECK (btrim(team_id) <> ''),
    team_name text NOT NULL,
    -- What Slack says the token may do, as read when it was saved.
    granted_scopes text[] NOT NULL,
    sealed_token bytea NOT NULL,
    connected_by_member_id text NOT NULL,
    connected_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

-- NULL follows the member's email choice for the category.
ALTER TABLE member_notification_preferences
    ADD COLUMN slack boolean,
    DROP CONSTRAINT member_notification_preferences_choice_check,
    ADD CONSTRAINT member_notification_preferences_choice_check
        CHECK (email IS NOT NULL OR in_app IS NOT NULL OR slack IS NOT NULL);

-- Finds the newest direct message to one member.
CREATE INDEX notification_deliveries_slack_direct
    ON notification_deliveries (workspace_id, recipient_member_id, id)
    WHERE channel = 'slack_direct';

-- Restate each list from the rule the database holds now, so entries other migrations added stay.
DO $$
DECLARE
    rule text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT rule
        FROM pg_constraint
        WHERE conrelid = 'notification_deliveries'::regclass
          AND conname = 'notification_deliveries_channel_check';
    EXECUTE format('ALTER TABLE notification_deliveries
                    DROP CONSTRAINT notification_deliveries_channel_check,
                    ADD CONSTRAINT notification_deliveries_channel_check
                    CHECK ((%s) OR channel = ''slack_direct'')', rule);

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT rule
        FROM pg_constraint
        WHERE conrelid = 'notification_deliveries'::regclass
          AND conname = 'notification_deliveries_failure_check';
    EXECUTE format('ALTER TABLE notification_deliveries
                    DROP CONSTRAINT notification_deliveries_failure_check,
                    ADD CONSTRAINT notification_deliveries_failure_check
                    CHECK ((%s) OR failure IN (''slack_person_not_found'', ''slack_person_unclear'',
                                               ''slack_access_refused''))', rule);

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT rule
        FROM pg_constraint
        WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    EXECUTE format('ALTER TABLE access_events
                    DROP CONSTRAINT access_events_kind_check,
                    ADD CONSTRAINT access_events_kind_check
                    CHECK ((%s) OR kind IN (''slack_messages_connected'',
                                            ''slack_messages_removed''))', rule);
END $$;
