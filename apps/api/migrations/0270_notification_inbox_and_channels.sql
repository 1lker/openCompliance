-- Each member chooses, per kind of event, whether it shows in their in-app inbox as well as how
-- it reaches them by email; an operator sets both as the workspace's defaults. A stored value
-- that is NULL follows the default, so a member who changed only one channel keeps following
-- the default for the other.

-- 1. A member's choice per category: email, in-app, or both. 0262 wrote `in_app = true` with
--    every row as a placeholder, so those become "follow the default".
ALTER TABLE member_notification_preferences
    ALTER COLUMN email DROP NOT NULL,
    ALTER COLUMN in_app DROP DEFAULT,
    ALTER COLUMN in_app DROP NOT NULL;
UPDATE member_notification_preferences SET in_app = NULL WHERE in_app;
ALTER TABLE member_notification_preferences
    ADD CONSTRAINT member_notification_preferences_choice_check
        CHECK (email IS NOT NULL OR in_app IS NOT NULL);

-- 2. The workspace default per category, now for the inbox too.
ALTER TABLE workspace_notification_defaults
    ALTER COLUMN email DROP NOT NULL,
    ADD COLUMN in_app boolean,
    ADD CONSTRAINT workspace_notification_defaults_choice_check
        CHECK (email IS NOT NULL OR in_app IS NOT NULL);

-- 3. Mentions land in the inbox too.
ALTER TABLE in_app_notifications DROP CONSTRAINT in_app_notifications_event_kind_check;
ALTER TABLE in_app_notifications ADD CONSTRAINT in_app_notifications_event_kind_check
    CHECK (event_kind IN (
        'work_digest', 'collection_incomplete', 'connector_attention', 'check_failed',
        'policy_acknowledgement_reminder', 'policy_approval_requested', 'assignment',
        'approval_requested', 'approval_decided', 'auditor_follow_up', 'auditor_reply',
        'auditor_resolved', 'engagement_access', 'mention'
    ));
