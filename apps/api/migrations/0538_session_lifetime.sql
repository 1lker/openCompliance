-- A session used to end eight hours after sign-in, whether or not it was in use. It now ends
-- after a time without use (the idle limit) and at the latest a fixed time after sign-in (the
-- longest session). A workspace administrator chooses both; without a stored row the defaults
-- are 24 hours without use and 7 days in all.
CREATE TABLE workspace_session_settings (
    workspace_id text PRIMARY KEY REFERENCES workspaces ON DELETE CASCADE,
    idle_minutes integer NOT NULL CHECK (idle_minutes BETWEEN 15 AND 43200),
    max_minutes integer NOT NULL CHECK (max_minutes BETWEEN 60 AND 43200),
    changed_by_member_id text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK (idle_minutes <= max_minutes)
);

-- `expires_at` stays the one moment every reader compares against. `started_at` fixes the
-- longest session and `last_active_at` moves when the browser reports that its reader is there.
ALTER TABLE sessions
    ADD COLUMN started_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    ADD COLUMN last_active_at timestamptz NOT NULL DEFAULT statement_timestamp();

-- A session open during the upgrade keeps the end it was given, and counts from its sign-in.
UPDATE sessions SET started_at = expires_at - interval '8 hours';

-- The workspace's two limits in minutes, with the defaults when it has chosen none.
CREATE FUNCTION session_idle_minutes(p_workspace text) RETURNS integer LANGUAGE sql STABLE AS $$
    SELECT COALESCE(
        (SELECT idle_minutes FROM workspace_session_settings WHERE workspace_id = p_workspace),
        1440)
$$;

CREATE FUNCTION session_max_minutes(p_workspace text) RETURNS integer LANGUAGE sql STABLE AS $$
    SELECT COALESCE(
        (SELECT max_minutes FROM workspace_session_settings WHERE workspace_id = p_workspace),
        10080)
$$;

-- When a session of this workspace ends: the earlier of its longest lifetime and its idle limit.
CREATE FUNCTION session_expiry(p_workspace text, p_started timestamptz, p_active timestamptz)
RETURNS timestamptz LANGUAGE sql STABLE AS $$
    SELECT LEAST(
        p_started + make_interval(mins => session_max_minutes(p_workspace)),
        p_active + make_interval(mins => session_idle_minutes(p_workspace)))
$$;

-- Every sign-in path inserts a session without naming its end. The default marks such a row, and
-- the trigger gives it the workspace's lifetime. A row that names its own end keeps it.
ALTER TABLE sessions ALTER COLUMN expires_at SET DEFAULT 'infinity';

CREATE FUNCTION sessions_set_expiry() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.expires_at = 'infinity' THEN
        NEW.expires_at := session_expiry(NEW.workspace_id, NEW.started_at, NEW.last_active_at);
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER sessions_set_expiry BEFORE INSERT ON sessions
    FOR EACH ROW EXECUTE FUNCTION sessions_set_expiry();

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
      WHERE conrelid='access_events'::regclass AND conname='access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
        CHECK ((%s) OR kind = %L)', installed, 'session_settings_changed');
END $$;
