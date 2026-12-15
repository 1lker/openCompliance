ALTER TYPE check_status ADD VALUE IF NOT EXISTS 'not_applicable';

-- Rule identity, target, collection run and coverage of a connector check.
-- The outcome stays in checks.status and observations stay in observations.
CREATE TABLE connector_check_records (
    workspace_id text NOT NULL CHECK (workspace_id <> 'demo'),
    check_id text NOT NULL,
    provider text NOT NULL CHECK (provider IN ('github', 'google_workspace')),
    rule_id text NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 128),
    rule_version text NOT NULL CHECK (length(rule_version) BETWEEN 1 AND 128),
    target_id text NOT NULL CHECK (length(target_id) BETWEEN 1 AND 256),
    target_name text NOT NULL CHECK (length(target_name) BETWEEN 1 AND 256),
    coverage text NOT NULL CHECK (coverage IN ('complete', 'partial', 'unknown')),
    coverage_reasons text[] NOT NULL CHECK (coverage_reasons <@ ARRAY[
        'missing_permission', 'pagination_gap', 'rate_limit', 'source_unavailable', 'out_of_licence'
    ]::text[]),
    record jsonb NOT NULL CHECK (jsonb_typeof(record) = 'object'),
    PRIMARY KEY (workspace_id, check_id),
    FOREIGN KEY (workspace_id, check_id) REFERENCES checks (workspace_id, id) ON DELETE CASCADE,
    CHECK ((coverage = 'complete') = (cardinality(coverage_reasons) = 0))
);

-- Connection health is append-only and never references a check outcome.
CREATE TABLE connector_health_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    provider text NOT NULL CHECK (provider IN ('github', 'google_workspace')),
    state text NOT NULL CHECK (state IN ('not_configured', 'configured', 'verified', 'degraded', 'revoked')),
    reason text CHECK (reason IN (
        'missing_permission', 'pagination_gap', 'rate_limit', 'source_unavailable', 'out_of_licence'
    )),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
CREATE INDEX connector_health_latest ON connector_health_events (workspace_id, provider, id DESC);

-- Existing receipts stay; each run gains the check recorded for it.
ALTER TABLE google_directory_runs
    ADD COLUMN check_id text,
    ADD FOREIGN KEY (workspace_id, check_id) REFERENCES checks (workspace_id, id);
