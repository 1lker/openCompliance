-- Durable collection alerts waiting for notification delivery. A scheduled run that
-- makes the consecutive incomplete streak reach the configured threshold raises one.
CREATE TABLE collection_alerts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id),
    source text NOT NULL CHECK (source IN ('github')),
    kind text NOT NULL CHECK (kind IN ('consecutive_incomplete_runs')),
    run_id bigint NOT NULL CHECK (run_id > 0),
    incomplete_runs integer NOT NULL CHECK (incomplete_runs > 0),
    reason text CHECK (reason IS NULL OR reason ~ '^[a-z0-9_]{1,64}$'),
    raised_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    delivered_at timestamptz CHECK (delivered_at IS NULL OR delivered_at >= raised_at),
    UNIQUE (workspace_id, source, kind, run_id)
);

CREATE INDEX collection_alerts_undelivered ON collection_alerts (raised_at) WHERE delivered_at IS NULL;
