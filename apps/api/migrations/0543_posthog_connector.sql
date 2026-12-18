-- Extend the installed provider constraints without losing other connectors.
DO $$
DECLARE
    relation_name text;
    constraint_name text;
    installed text;
BEGIN
    FOREACH relation_name IN ARRAY ARRAY['connector_check_records','connector_health_events','connector_inventory'] LOOP
        constraint_name := relation_name || '_provider_check';
        SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
            WHERE conrelid = relation_name::regclass AND conname = constraint_name;
        EXECUTE format('ALTER TABLE %I DROP CONSTRAINT %I', relation_name, constraint_name);
        EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I CHECK ((%s) OR provider = %L)',
            relation_name, constraint_name, installed,
            'posthog');
    END LOOP;
END $$;

-- The schedule of the PostHog checks of a workspace, as an operator saved it, and the
-- lease of the run in progress. No scheduled run starts until an operator enables the schedule.
CREATE TABLE posthog_check_schedules (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    interval_hours integer CHECK (interval_hours BETWEEN 1 AND 168),
    enabled boolean NOT NULL DEFAULT false,
    next_due_at timestamptz,
    lease_until timestamptz,
    claim_fence bigint NOT NULL DEFAULT 0,
    updated_by_member_id text,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK ((interval_hours IS NULL) = (next_due_at IS NULL)
       AND (interval_hours IS NULL) = (updated_by_member_id IS NULL)),
    CHECK (interval_hours IS NOT NULL OR NOT enabled)
);
-- One PostHog run stores the IDs of all recorded checks and the receipt that replays
-- offline. The receipt holds no token.
CREATE TABLE posthog_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    target text NOT NULL CHECK (target <> ''),
    trigger text NOT NULL CHECK (trigger IN ('scheduled', 'manual')),
    requested_by_member_id text,
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('passed', 'failed', 'insufficient_evidence')),
    complete boolean NOT NULL,
    failure text CHECK (failure IN ('secret_unreadable', 'token_refused', 'unavailable')),
    check_ids text[] NOT NULL CHECK (cardinality(check_ids) > 0),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    CHECK ((trigger = 'manual') = (requested_by_member_id IS NOT NULL)),
    CHECK (failure IS NULL OR NOT complete)
);
CREATE INDEX posthog_runs_latest ON posthog_runs (workspace_id, target, id DESC);
