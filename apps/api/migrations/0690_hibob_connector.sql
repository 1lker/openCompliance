-- HiBob joins the providers a connector check, connection health, and the inventory can
-- name.

-- Each list is extended from the constraint as it stands, so this migration does not depend on
-- which other connector migrations ran before it.
DO $$
DECLARE
    target text;
    previous_check text;
BEGIN
    FOREACH target IN ARRAY ARRAY['connector_check_records', 'connector_health_events', 'connector_inventory'] LOOP
        SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check FROM pg_constraint
            WHERE conrelid = target::regclass AND conname = target || '_provider_check';
        EXECUTE format('ALTER TABLE %I DROP CONSTRAINT %I', target, target || '_provider_check');
        EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I CHECK ((%s) OR provider = %L)',
            target, target || '_provider_check', previous_check, 'hibob');
    END LOOP;
END $$;

-- The schedule of the HiBob roster check of a workspace, as an operator saved it,
-- and the lease of the run in progress. No scheduled run starts until an operator enables the
-- schedule.
CREATE TABLE hibob_check_schedules (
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
-- One run of the HiBob roster check: its outcome, the check it recorded, and the
-- receipt that replays offline. The receipt never holds the token.
CREATE TABLE hibob_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    scope_id text NOT NULL CHECK (scope_id <> ''),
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
CREATE INDEX hibob_runs_latest ON hibob_runs (workspace_id, scope_id, id DESC);
-- Every run is compared with the workspace's latest full one, whichever service user it used.
CREATE INDEX hibob_runs_latest_of_workspace ON hibob_runs (workspace_id, id DESC);

-- People whose details were erased here, by HiBob's ID alone. A later run does not carry them over as
-- people HiBob no longer shows. A row goes when a later run is shown the person as
-- working here.
CREATE TABLE hibob_erased_people (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    person_id text NOT NULL CHECK (person_id <> ''),
    erased_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, person_id)
);

-- How many erasures there were. A run that began before the last one records nothing: it may hold
-- somebody who was erased since.
CREATE TABLE hibob_erasures (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    erasures bigint NOT NULL CHECK (erasures > 0)
);

-- The HiBob run and schedule events join the Activity kinds already allowed.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check FROM pg_constraint
        WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format($check$ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK (
        (%s) OR kind IN (%L, %L))$check$, previous_check,
        'hibob_collected', 'hibob_schedule_configured');
END $$;

-- HiBob joins the HR systems whose people roster the leaver and account-linking tests read.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check FROM pg_constraint
        WHERE conrelid = 'hr_rosters'::regclass AND conname = 'hr_rosters_provider_check';
    ALTER TABLE hr_rosters DROP CONSTRAINT hr_rosters_provider_check;
    EXECUTE format('ALTER TABLE hr_rosters ADD CONSTRAINT hr_rosters_provider_check CHECK ((%s) OR provider = %L)',
        previous_check, 'hibob');
END $$;
