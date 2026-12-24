-- Activity left out what some changes were. New kinds:
--   control_reviewed: a review of a control was recorded. audit_item_id is the review, which keeps the outcome.
--   member_notifications_changed: a member changed how notices reach them.
--   ad_hoc_task_created, ad_hoc_task_updated, ad_hoc_task_completed: a task was added, edited or completed. They
--     replace ad_hoc_task_recorded, which older events keep. sync_record is 'task <id>', as for a task closed
--     from a connected tool.
--   ai_assistant_access_on, ai_assistant_access_off: they replace ai_assistant_access_changed, which older events
--     keep and which never said which of the two happened.
-- workspace_name_change is {"previous": text|null, "new": text}; it is NULL for a change recorded before this.
ALTER TABLE access_events
    ADD COLUMN workspace_name_change jsonb,
    ADD CONSTRAINT access_events_workspace_name_change_check CHECK (
        workspace_name_change IS NULL
        OR (kind = 'workspace_name_changed' AND jsonb_typeof(workspace_name_change) = 'object')
    );

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%s))',
        installed,
        (SELECT string_agg(quote_literal(kind), ', ') FROM unnest(ARRAY[
            'control_reviewed', 'member_notifications_changed', 'ad_hoc_task_created', 'ad_hoc_task_updated',
            'ad_hoc_task_completed', 'ai_assistant_access_on', 'ai_assistant_access_off'
        ]) kind)
    );
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_control_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_control_target_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_control_target_check CHECK (
             CASE WHEN kind = %L
                 THEN control_id IS NOT NULL AND control_revision IS NOT NULL AND control_revision > 0
                      AND audit_item_id IS NOT NULL AND audit_item_id ~ ''^[1-9][0-9]*$''
                      AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL
                      AND applicability_statement_id IS NULL
                 ELSE (%s)
             END)',
        'control_reviewed', installed
    );
END $$;
