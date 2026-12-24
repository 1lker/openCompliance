-- Projects and folders of the Google Cloud organization that an administrator left out of the tests,
-- each with a reason. A row stays after the resource is read again, so who left it out, why and
-- until when can still be told.
CREATE TABLE google_cloud_exclusions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    -- The organization it was left out of. Once the connection reads another one, it no longer applies.
    organization_id text NOT NULL CHECK (organization_id ~ '^[0-9]+$'),
    resource text NOT NULL CHECK (resource ~ '^(projects/[a-z][a-z0-9-]{4,28}[a-z0-9]|folders/[0-9]+)$'),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 200),
    -- The projects it was or held when it was left out; each run records those it finds later.
    projects text[] NOT NULL,
    added_by_member_id text NOT NULL,
    added_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    removed_by_member_id text,
    removed_at timestamptz,
    CHECK ((removed_at IS NULL) = (removed_by_member_id IS NULL))
);
CREATE UNIQUE INDEX google_cloud_exclusions_standing
    ON google_cloud_exclusions (workspace_id, organization_id, resource) WHERE removed_at IS NULL;

-- What each run left out: the resource, its reason, the projects that went unread for it, and whether
-- the organization no longer lists it. Null on a
-- run recorded before, and on one that never listed the organization.
ALTER TABLE google_cloud_runs ADD COLUMN left_out jsonb CHECK (jsonb_typeof(left_out) = 'array');

-- Leaves these projects out at once, as connector_targets_gone does, and also one that has no result
-- yet: a run that began before may still record it, and nothing waits for a first result of it.
CREATE FUNCTION google_cloud_projects_left_out(workspace text, gone text[])
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    PERFORM connector_targets_gone(workspace, 'google_cloud', gone);
    INSERT INTO connector_repositories_left (workspace_id, provider, repository_id, left_at)
    SELECT DISTINCT workspace, 'google_cloud', project.id, statement_timestamp()
    FROM unnest(gone) AS project(id)
    ON CONFLICT (workspace_id, provider, repository_id) DO NOTHING;
    UPDATE connector_read_targets known
    SET removed_at = GREATEST(known.since, statement_timestamp()),
        absent_at = GREATEST(known.since, statement_timestamp())
    WHERE (known.workspace_id, known.provider) = (workspace, 'google_cloud')
      AND known.target_id = ANY(gone) AND known.removed_at IS NULL;
END
$$;

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L))',
        installed, 'google_cloud_exclusion_added', 'google_cloud_exclusion_removed'
    );
END $$;

-- A connection whose every project is left out reads nothing, though the source answers.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'connector_health_events'::regclass
      AND conname = 'connector_health_events_reason_check';
    ALTER TABLE connector_health_events DROP CONSTRAINT connector_health_events_reason_check;
    EXECUTE format(
        'ALTER TABLE connector_health_events ADD CONSTRAINT connector_health_events_reason_check CHECK ((%s) OR reason = %L)',
        installed, 'everything_left_out'
    );
END $$;
