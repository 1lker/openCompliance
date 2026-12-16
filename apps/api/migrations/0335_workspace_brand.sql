-- The workspace's brand: its website and its logo. A workspace administrator sets them on Settings, every member
-- reads them, and the guided first run asks for the website. The logo is a small PNG, JPEG or WebP image kept in the
-- row itself (at most 256 KiB, checked by its leading bytes on upload); SVG is refused, since it can carry script.
ALTER TABLE workspaces
    ADD COLUMN website text
        CHECK (website IS NULL OR (length(website) BETWEEN 9 AND 2000 AND website ~* '^https://[^[:space:]]+$')),
    ADD COLUMN logo bytea CHECK (logo IS NULL OR length(logo) BETWEEN 1 AND 262144),
    ADD COLUMN logo_media_type text CHECK (logo_media_type IN ('image/png', 'image/jpeg', 'image/webp')),
    ADD COLUMN logo_updated_at timestamptz,
    ADD CONSTRAINT workspaces_logo_complete CHECK (
        (logo IS NULL AND logo_media_type IS NULL AND logo_updated_at IS NULL)
        OR (logo IS NOT NULL AND logo_media_type IS NOT NULL AND logo_updated_at IS NOT NULL)
    );

-- Extend the installed constraint without dropping event kinds added by intervening migrations.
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
        previous_check, 'workspace_website_changed', 'workspace_logo_changed'
    );
END $$;
