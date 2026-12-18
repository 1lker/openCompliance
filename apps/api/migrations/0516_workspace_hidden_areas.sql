-- The areas a workspace does not use. They only leave the navigation: their pages and records stay.
ALTER TABLE workspaces
    ADD COLUMN hidden_areas text[] NOT NULL DEFAULT '{}' CHECK (
        hidden_areas <@ ARRAY[
            'vulnerabilities', 'people', 'risk-register', 'governance', 'vendors', 'incidents',
            'changes', 'access-reviews', 'internal-audits', 'privacy', 'trust-center'
        ]::text[]
    );

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
      WHERE conrelid='access_events'::regclass AND conname='access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
        CHECK ((%s) OR kind = %L)', installed, 'workspace_areas_changed');
END $$;
