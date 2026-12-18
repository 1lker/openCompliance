-- Sentry, Notion, Confluence and Zendesk join the providers a connector check, connection
-- health and the inventory can name. Each list is extended from the installed constraint, so a
-- provider another migration added stays allowed.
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
        EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I CHECK ((%s) OR provider IN (%L,%L,%L,%L))',
            relation_name, constraint_name, installed,
            'sentry', 'notion', 'confluence', 'zendesk');
    END LOOP;
END $$;

-- The schedule of the Sentry member two-factor check of a workspace, as an operator saved it, and the
-- lease of the run in progress. No scheduled run starts until an operator enables the schedule.
CREATE TABLE sentry_check_schedules (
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
-- One run of the Sentry check: its outcome, the check it recorded, and the receipt that replays
-- offline. The receipt holds no token.
CREATE TABLE sentry_runs (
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
    check_id text NOT NULL,
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    CHECK ((trigger = 'manual') = (requested_by_member_id IS NOT NULL)),
    CHECK (failure IS NULL OR NOT complete)
);
CREATE INDEX sentry_runs_latest ON sentry_runs (workspace_id, target, id DESC);

-- The schedule of the Notion member email domain check of a workspace, as an operator saved it, and the
-- lease of the run in progress. No scheduled run starts until an operator enables the schedule.
CREATE TABLE notion_check_schedules (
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
-- One run of the Notion check: its outcome, the check it recorded, and the receipt that replays
-- offline. The receipt holds no token.
CREATE TABLE notion_runs (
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
    check_id text NOT NULL,
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    CHECK ((trigger = 'manual') = (requested_by_member_id IS NOT NULL)),
    CHECK (failure IS NULL OR NOT complete)
);
CREATE INDEX notion_runs_latest ON notion_runs (workspace_id, target, id DESC);

-- The schedule of the Confluence anonymous space access check of a workspace, as an operator saved it, and the
-- lease of the run in progress. No scheduled run starts until an operator enables the schedule.
CREATE TABLE confluence_check_schedules (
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
-- One run of the Confluence check: its outcome, the check it recorded, and the receipt that replays
-- offline. The receipt holds no token.
CREATE TABLE confluence_runs (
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
    check_id text NOT NULL,
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    CHECK ((trigger = 'manual') = (requested_by_member_id IS NOT NULL)),
    CHECK (failure IS NULL OR NOT complete)
);
CREATE INDEX confluence_runs_latest ON confluence_runs (workspace_id, target, id DESC);

-- The schedule of the Zendesk team member two-factor check of a workspace, as an operator saved it, and the
-- lease of the run in progress. No scheduled run starts until an operator enables the schedule.
CREATE TABLE zendesk_check_schedules (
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
-- One run of the Zendesk check: its outcome, the check it recorded, and the receipt that replays
-- offline. The receipt holds no token.
CREATE TABLE zendesk_runs (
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
    check_id text NOT NULL,
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    CHECK ((trigger = 'manual') = (requested_by_member_id IS NOT NULL)),
    CHECK (failure IS NULL OR NOT complete)
);
CREATE INDEX zendesk_runs_latest ON zendesk_runs (workspace_id, target, id DESC);

-- The run and schedule events of the four connectors join the installed event kinds.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check FROM pg_constraint
        WHERE conrelid='access_events'::regclass AND conname='access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format($check$ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK (
        (%s) OR kind IN (%L,%L,%L,%L,%L,%L,%L,%L))$check$, previous_check,
        'sentry_collected','sentry_schedule_configured','notion_collected',
        'notion_schedule_configured','confluence_collected','confluence_schedule_configured',
        'zendesk_collected','zendesk_schedule_configured');
END $$;
