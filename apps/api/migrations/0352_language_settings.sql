-- The account stores the choice, never the language Auto resolved to on a particular device.
ALTER TABLE workspace_members
    ADD COLUMN interface_language text NOT NULL DEFAULT 'auto'
        CHECK (interface_language = 'auto' OR interface_language ~ '^[a-z]{2,3}(-[A-Z]{2})?$');

ALTER TABLE workspaces
    ADD COLUMN default_language text NOT NULL DEFAULT 'en'
        CHECK (default_language ~ '^[a-z]{2,3}(-[A-Z]{2})?$');

-- Preserve every event kind already installed.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L))',
        previous_check, 'member_language_changed', 'workspace_language_changed'
    );
END $$;
