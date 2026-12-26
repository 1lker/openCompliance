-- Websites: the host names of the organisation's own websites an administrator lists, how often they
-- are tested, and the runs. Results are ordinary connector check records of the provider 'websites'.

-- Each list is extended from the constraint as it stands, so this migration does not depend on
-- which other connector migrations ran before it.
DO $$
DECLARE
    target text;
    previous_check text;
BEGIN
    FOREACH target IN ARRAY ARRAY['connector_check_records', 'connector_health_events'] LOOP
        SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check FROM pg_constraint
            WHERE conrelid = target::regclass AND conname = target || '_provider_check';
        EXECUTE format('ALTER TABLE %I DROP CONSTRAINT %I', target, target || '_provider_check');
        EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I CHECK ((%s) OR provider = %L)',
            target, target || '_provider_check', previous_check, 'websites');
    END LOOP;

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check FROM pg_constraint
        WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format($check$ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK (
        (%s) OR kind IN (%L, %L, %L))$check$, previous_check,
        'website_added', 'website_removed', 'website_schedule_changed');
END $$;

CREATE TABLE websites (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    -- The host name as DNS holds it: lowercase, an international name in its ASCII form.
    name text NOT NULL CHECK (length(name) BETWEEN 3 AND 253 AND name = lower(name)),
    last_checked_at timestamptz,
    added_by_member_id text NOT NULL,
    added_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, name)
);

-- One row per workspace holds the run lease and, once an administrator saves a schedule, its interval.
-- The interval and the next due time stay null until then, and only a saved schedule is ever due.
CREATE TABLE website_schedules (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    interval_hours integer CHECK (interval_hours BETWEEN 1 AND 168),
    next_due_at timestamptz CHECK (isfinite(next_due_at)),
    lease_expires_at timestamptz CHECK (lease_expires_at IS NULL OR isfinite(lease_expires_at)),
    claim_fence bigint NOT NULL DEFAULT 0,
    CHECK ((interval_hours IS NULL) = (next_due_at IS NULL))
);

CREATE TABLE website_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    trigger text NOT NULL CHECK (trigger IN ('manual', 'scheduled')),
    started_at timestamptz NOT NULL CHECK (isfinite(started_at)),
    finished_at timestamptz NOT NULL CHECK (isfinite(finished_at) AND finished_at >= started_at),
    -- True when every website could be read.
    complete boolean NOT NULL,
    websites integer NOT NULL CHECK (websites >= 0)
);
CREATE INDEX website_runs_latest ON website_runs (workspace_id, id DESC);

-- As for the email domains (0618): the results of a website nobody lists any more count nowhere, and
-- count again once it is listed again.
CREATE FUNCTION note_website_listed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM connector_targets_gone(OLD.workspace_id, 'websites', ARRAY[OLD.name]);
    ELSE
        PERFORM connector_targets_back(
            NEW.workspace_id, 'websites', ARRAY[NEW.name], known.left_at)
        FROM connector_repositories_left known
        WHERE (known.workspace_id, known.provider, known.repository_id)
              = (NEW.workspace_id, 'websites', NEW.name);
    END IF;
    RETURN NULL;
END
$$;
CREATE TRIGGER websites_listed AFTER INSERT OR DELETE ON websites
    FOR EACH ROW EXECUTE FUNCTION note_website_listed();
