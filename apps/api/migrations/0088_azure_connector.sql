-- Azure joins the providers a connector check, connection health and the connector
-- inventory can name.
ALTER TABLE connector_check_records DROP CONSTRAINT connector_check_records_provider_check;
ALTER TABLE connector_check_records ADD CONSTRAINT connector_check_records_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'azure'));

ALTER TABLE connector_health_events DROP CONSTRAINT connector_health_events_provider_check;
ALTER TABLE connector_health_events ADD CONSTRAINT connector_health_events_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'azure'));

ALTER TABLE connector_inventory DROP CONSTRAINT connector_inventory_provider_check;
ALTER TABLE connector_inventory ADD CONSTRAINT connector_inventory_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'azure'));

-- One run of the Azure tests over the configured subscriptions, scheduled or started by an
-- operator. The schedule reads when the latest one started; the connection screen shows it.
CREATE TABLE azure_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    -- The operator who chose Run now; empty for a scheduled run.
    requested_by_member_id text CHECK (length(requested_by_member_id) BETWEEN 1 AND 128),
    started_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    finished_at timestamptz,
    -- Subscriptions the run was asked to read, and whether every subscription and every
    -- test read its full scope.
    subscriptions integer CHECK (subscriptions >= 0),
    complete boolean,
    CHECK ((finished_at IS NULL) = (complete IS NULL)),
    CHECK ((finished_at IS NULL) = (subscriptions IS NULL))
);
CREATE INDEX azure_runs_latest ON azure_runs (workspace_id, id DESC);
