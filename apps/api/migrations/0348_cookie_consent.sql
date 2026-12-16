-- Immutable notices preserve exactly what each visitor was offered.
CREATE TABLE cookie_sites (
    workspace_id text PRIMARY KEY REFERENCES workspaces(id),
    site_key text UNIQUE NOT NULL DEFAULT gen_random_uuid()::text
);
CREATE TABLE cookie_notices (
    site_key text NOT NULL REFERENCES cookie_sites(site_key),
    version integer NOT NULL CHECK (version > 0),
    settings jsonb NOT NULL,
    PRIMARY KEY (site_key, version)
);
CREATE TABLE cookie_decisions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    site_key text NOT NULL,
    version integer NOT NULL,
    visitor text NOT NULL,
    language text NOT NULL CHECK (language IN ('en', 'tr')),
    accepted text[] NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (site_key, version) REFERENCES cookie_notices(site_key, version)
);
CREATE INDEX cookie_history ON cookie_decisions(site_key, id DESC);
CREATE TABLE cookie_observations (
    site_key text NOT NULL,
    version integer NOT NULL,
    name text NOT NULL,
    slot smallint NOT NULL CHECK (slot BETWEEN 1 AND 500),
    UNIQUE (site_key, version, slot),
    seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (site_key, version, name),
    FOREIGN KEY (site_key, version) REFERENCES cookie_notices(site_key, version)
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
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L)',
        previous_check, 'cookie_banner_published'
    );
END;
$$;
