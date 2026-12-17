-- Program responsibilities shared with an audit engagement. The row only says that the audit team
-- may read them: what they read comes from program_responsibility_changes, bounded by the
-- engagement's period, so nothing is copied here.
CREATE TABLE audit_engagement_responsibilities (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    selected_by_member_id text NOT NULL,
    selected_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(selected_at)),
    PRIMARY KEY (workspace_id, engagement_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id)
);

-- The history an engagement reads is every holder change up to the last day of its period.
CREATE INDEX program_responsibility_changes_by_responsibility
    ON program_responsibility_changes (workspace_id, responsibility, changed_at, id);

-- A holder change and the sharing of the responsibilities with an audit engagement are workspace
-- activity. A holder change names its row of program_responsibility_changes in audit_item_id; the
-- engagement events name the engagement. Keep every installed kind.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
         CHECK ((%s) OR kind IN (%L, %L, %L, %L))',
        installed,
        'program_responsibility_holder_changed', 'audit_responsibilities_selected',
        'audit_responsibilities_removed', 'audit_responsibilities_read'
    );
END $$;

ALTER TABLE access_events ADD CONSTRAINT access_events_responsibility_target_check CHECK (
    CASE
        WHEN kind = 'program_responsibility_holder_changed'
            THEN audit_item_id IS NOT NULL AND audit_item_id ~ '^[1-9][0-9]*$'
                 AND audit_engagement_id IS NULL
        WHEN kind IN ('audit_responsibilities_selected', 'audit_responsibilities_removed',
                      'audit_responsibilities_read')
            THEN audit_engagement_id IS NOT NULL AND audit_item_id IS NULL
        ELSE TRUE
    END
);
