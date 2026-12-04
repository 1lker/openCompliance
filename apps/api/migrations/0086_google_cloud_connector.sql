-- Google Cloud joins the connector providers. Its tests record into the shared check
-- record; each run, scheduled or started by an operator, is kept here so the schedule
-- knows when the last one started and the connection screen can show it.
ALTER TABLE connector_check_records DROP CONSTRAINT connector_check_records_provider_check;
ALTER TABLE connector_check_records ADD CONSTRAINT connector_check_records_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'google_cloud'));

ALTER TABLE connector_health_events DROP CONSTRAINT connector_health_events_provider_check;
ALTER TABLE connector_health_events ADD CONSTRAINT connector_health_events_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'google_cloud'));

CREATE TABLE google_cloud_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    -- The operator who chose Run now; empty for a scheduled run.
    requested_by_member_id text CHECK (length(requested_by_member_id) BETWEEN 1 AND 128),
    started_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    finished_at timestamptz,
    -- Projects the run read, and whether every project and every test read its full scope.
    projects integer CHECK (projects >= 0),
    complete boolean,
    CHECK ((finished_at IS NULL) = (complete IS NULL)),
    CHECK ((finished_at IS NULL) = (projects IS NULL))
);
CREATE INDEX google_cloud_runs_latest ON google_cloud_runs (workspace_id, id DESC);
