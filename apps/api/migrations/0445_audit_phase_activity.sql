-- Snapshot both ranges on the event so later plan edits cannot rewrite history.
ALTER TABLE access_events ADD COLUMN audit_phase_change jsonb,
    ADD CONSTRAINT access_events_audit_phase_change_check CHECK (
        CASE WHEN kind = 'audit_phase_dates_changed'
            THEN audit_engagement_id IS NOT NULL AND audit_item_id IS NULL
                 AND audit_phase_change IS NOT NULL AND jsonb_typeof(audit_phase_change) = 'object'
            ELSE audit_phase_change IS NULL
        END
    );

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L)',
        installed, 'audit_phase_dates_changed'
    );
END $$;
