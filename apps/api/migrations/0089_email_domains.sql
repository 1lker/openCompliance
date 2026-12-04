-- Email domains: the domains an operator lists, how often they are checked, and the runs.
-- Results are ordinary connector check records of the provider 'email_domain'.

ALTER TABLE connector_check_records DROP CONSTRAINT connector_check_records_provider_check;
ALTER TABLE connector_check_records ADD CONSTRAINT connector_check_records_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'email_domain'));

ALTER TABLE connector_health_events DROP CONSTRAINT connector_health_events_provider_check;
ALTER TABLE connector_health_events ADD CONSTRAINT connector_health_events_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'email_domain'));

CREATE TABLE email_domains (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    name text NOT NULL CHECK (length(name) BETWEEN 3 AND 253 AND name = lower(name)),
    -- False for a parked domain, which never sends mail.
    sends_mail boolean NOT NULL,
    -- DKIM selectors the domain signs with; DNS cannot list them.
    selectors text[] NOT NULL CHECK (sends_mail OR cardinality(selectors) = 0),
    dnssec text CHECK (dnssec IN ('validated', 'not_signed', 'not_determinable')),
    last_checked_at timestamptz,
    added_by_member_id text NOT NULL,
    added_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, name)
);

-- One schedule per workspace, created with its first domain. A run holds the lease while it reads.
CREATE TABLE email_domain_schedules (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    interval_hours integer NOT NULL CHECK (interval_hours BETWEEN 1 AND 168),
    next_due_at timestamptz NOT NULL CHECK (isfinite(next_due_at)),
    lease_expires_at timestamptz CHECK (lease_expires_at IS NULL OR isfinite(lease_expires_at))
);

CREATE TABLE email_domain_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    trigger text NOT NULL CHECK (trigger IN ('manual', 'scheduled')),
    started_at timestamptz NOT NULL CHECK (isfinite(started_at)),
    finished_at timestamptz NOT NULL CHECK (isfinite(finished_at) AND finished_at >= started_at),
    -- True when every lookup of every domain was answered.
    complete boolean NOT NULL,
    domains integer NOT NULL CHECK (domains >= 0)
);
CREATE INDEX email_domain_runs_latest ON email_domain_runs (workspace_id, id DESC);
