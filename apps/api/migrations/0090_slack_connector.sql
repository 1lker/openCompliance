-- Slack joins the providers a connector check and connection health can name. The list is every provider on main, plus Slack.
ALTER TABLE connector_check_records DROP CONSTRAINT connector_check_records_provider_check;
ALTER TABLE connector_check_records ADD CONSTRAINT connector_check_records_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'google_cloud', 'email_domain', 'slack'));
ALTER TABLE connector_health_events DROP CONSTRAINT connector_health_events_provider_check;
ALTER TABLE connector_health_events ADD CONSTRAINT connector_health_events_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'google_cloud', 'email_domain', 'slack'));

-- The Slack workspace connected to an Open Compliance workspace. The user token is sealed
-- with the server encryption secret and never stored in clear. An Enterprise install also holds
-- admin.users:read; SSO counts for two-factor only where the operator confirmed that the
-- identity provider enforces multi-factor authentication. The schedule never turns itself
-- off; a lease keeps two servers from running the same due run, and the claim fence, new on
-- every connect, keeps a run from recording under a connection it did not read. team_id is the
-- team the installation accepts (a workspace, or the Enterprise organization); read_team_id is
-- the workspace auth.test names, which the tests read.
CREATE SEQUENCE slack_connection_fence;
CREATE TABLE slack_connections (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    team_id text NOT NULL CHECK (team_id ~ '^[A-Z0-9]{1,32}$'),
    read_team_id text NOT NULL CHECK (read_team_id ~ '^[A-Z0-9]{1,32}$'),
    enterprise_id text CHECK (enterprise_id ~ '^[A-Z0-9]{1,32}$'),
    team_name text NOT NULL CHECK (length(team_name) BETWEEN 1 AND 256),
    plan text NOT NULL CHECK (plan IN ('enterprise', 'not_enterprise')),
    sealed_token bytea NOT NULL,
    granted_scopes text[] NOT NULL,
    interval_hours integer NOT NULL CHECK (interval_hours BETWEEN 1 AND 168),
    max_owners_and_admins integer CHECK (max_owners_and_admins >= 0),
    enterprise_install boolean NOT NULL,
    sso_enforces_mfa boolean NOT NULL,
    next_due_at timestamptz NOT NULL,
    lease_until timestamptz,
    claim_fence bigint NOT NULL DEFAULT nextval('slack_connection_fence'),
    connected_by_member_id text NOT NULL,
    connected_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

-- An install an operator started and has not finished: bound to the session that started it,
-- usable once and only until it expires.
CREATE TABLE slack_install_states (
    session_digest bytea PRIMARY KEY REFERENCES sessions (digest) ON DELETE CASCADE,
    workspace_id text NOT NULL REFERENCES workspaces (id),
    member_id text NOT NULL,
    state_digest bytea NOT NULL,
    interval_hours integer NOT NULL CHECK (interval_hours BETWEEN 1 AND 168),
    max_owners_and_admins integer CHECK (max_owners_and_admins >= 0),
    enterprise_install boolean NOT NULL,
    sso_enforces_mfa boolean NOT NULL,
    expires_at timestamptz NOT NULL
);

-- One run of every Slack test: who or what started it and the check each test recorded.
CREATE TABLE slack_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    team_id text NOT NULL,
    trigger text NOT NULL CHECK (trigger IN ('scheduled', 'manual')),
    requested_by_member_id text,
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    complete boolean NOT NULL,
    checks jsonb NOT NULL CHECK (jsonb_typeof(checks) = 'array'),
    CHECK ((trigger = 'manual') = (requested_by_member_id IS NOT NULL))
);
CREATE INDEX slack_runs_latest ON slack_runs (workspace_id, id DESC);
