-- New hires (#2013): one checklist for each person who starts, with the steps recorded elsewhere
-- (policies, trainings, background screening, device) read from their own records and the team's own
-- steps confirmed by hand.

-- The day a source of people was first read in full. Whoever started by then already worked here and
-- is not a new hire. The row outlives a disconnect or a change of source.
CREATE TABLE people_source_first_reads (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    provider text NOT NULL CHECK (length(provider) BETWEEN 1 AND 64),
    first_read_on date NOT NULL,
    PRIMARY KEY (workspace_id, provider)
);

-- For sources already in use: the day the first of their people was added.
INSERT INTO people_source_first_reads (workspace_id, provider, first_read_on)
SELECT workspace_id, split_part(external_ref, ':', 1),
       min((created_at AT TIME ZONE 'UTC')::date)
FROM policy_directory_people
WHERE external_ref ~ '^(rippling|bamboohr|deel|personio|google_workspace|okta|entra):'
GROUP BY workspace_id, split_part(external_ref, ':', 1);

-- A person whose first weeks are tracked. Found in a source of people, or added by a member. One
-- that is not a new hire after all is dismissed, never deleted, so it is not found again.
CREATE TABLE new_hires (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    person_id bigint NOT NULL,
    start_on date NOT NULL CHECK (start_on >= DATE '2000-01-01'),
    -- Null when a source of people listed them.
    added_by_member_id text CHECK (btrim(added_by_member_id) <> ''),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    dismissed_at timestamptz,
    dismissed_by_member_id text,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, person_id) REFERENCES policy_directory_people (workspace_id, id),
    CHECK (num_nonnulls(dismissed_at, dismissed_by_member_id) IN (0, 2))
);
CREATE UNIQUE INDEX new_hires_standing ON new_hires (workspace_id, person_id, start_on)
    WHERE dismissed_at IS NULL;
CREATE INDEX new_hires_person ON new_hires (workspace_id, person_id);
CREATE INDEX new_hires_start ON new_hires (workspace_id, start_on DESC, id DESC);

-- How the workspace tracks a step the product reads itself. Without a row the step is tracked once
-- the workspace has the record it reads: a policy sent out, a training, a screening import or a
-- connected device manager.
CREATE TABLE new_hire_recorded_steps (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    step text NOT NULL CHECK (step IN ('policies', 'trainings', 'screening', 'device')),
    tracked boolean NOT NULL,
    owner_member_id text CHECK (btrim(owner_member_id) <> ''),
    due_offset_days integer CHECK (due_offset_days BETWEEN 0 AND 365),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_by_member_id text NOT NULL CHECK (btrim(updated_by_member_id) <> ''),
    PRIMARY KEY (workspace_id, step),
    -- Policies and trainings carry their own due dates and are done by the person themselves.
    CHECK (step IN ('screening', 'device')
           OR (owner_member_id IS NULL AND due_offset_days IS NULL))
);

-- The team's own steps. An archived step stays with the people who started before it was archived.
CREATE TABLE new_hire_steps (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    name text NOT NULL CHECK (btrim(name) <> '' AND length(name) <= 160),
    owner_member_id text NOT NULL CHECK (btrim(owner_member_id) <> ''),
    -- Days after the start date by which it is done.
    due_offset_days integer NOT NULL CHECK (due_offset_days BETWEEN 0 AND 365),
    evidence_required boolean NOT NULL,
    -- It applies to people who start on or after this day.
    applies_from date NOT NULL CHECK (applies_from >= DATE '2000-01-01'),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    created_by_member_id text NOT NULL CHECK (btrim(created_by_member_id) <> ''),
    archived_at timestamptz,
    archived_by_member_id text,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, id, evidence_required),
    CHECK (num_nonnulls(archived_at, archived_by_member_id) IN (0, 2))
);
CREATE UNIQUE INDEX new_hire_steps_active_name ON new_hire_steps (workspace_id, lower(name))
    WHERE archived_at IS NULL;

-- A member's confirmation that a step was done on a day. Never changed; a wrong one is withdrawn
-- with who withdrew it and when. The person never confirms their own steps: the API refuses it.
CREATE TABLE new_hire_confirmations (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    new_hire_id bigint NOT NULL,
    step_id bigint,
    recorded_step text CHECK (recorded_step IN ('screening', 'device')),
    evidence_required boolean NOT NULL,
    completed_on date NOT NULL CHECK (completed_on >= DATE '2000-01-01'),
    reference text NOT NULL CHECK (
        length(reference) <= 300
        AND (btrim(reference) <> '' OR (NOT evidence_required AND reference = ''))
    ),
    confirmed_by_member_id text NOT NULL CHECK (btrim(confirmed_by_member_id) <> ''),
    confirmed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    withdrawn_at timestamptz,
    withdrawn_by_member_id text,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, new_hire_id) REFERENCES new_hires (workspace_id, id),
    FOREIGN KEY (workspace_id, step_id, evidence_required)
        REFERENCES new_hire_steps (workspace_id, id, evidence_required),
    CHECK (num_nonnulls(step_id, recorded_step) = 1),
    CHECK (step_id IS NOT NULL OR evidence_required),
    CHECK (completed_on <= (confirmed_at AT TIME ZONE 'UTC')::date),
    CHECK (num_nonnulls(withdrawn_at, withdrawn_by_member_id) IN (0, 2)),
    CHECK (withdrawn_at IS NULL OR withdrawn_at >= confirmed_at)
);
CREATE UNIQUE INDEX new_hire_confirmations_standing
    ON new_hire_confirmations (workspace_id, new_hire_id, COALESCE(recorded_step, step_id::text))
    WHERE withdrawn_at IS NULL;

CREATE TABLE new_hire_confirmation_documents (
    workspace_id text NOT NULL,
    confirmation_id bigint NOT NULL,
    document_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, confirmation_id, document_id),
    FOREIGN KEY (workspace_id, confirmation_id)
        REFERENCES new_hire_confirmations (workspace_id, id),
    FOREIGN KEY (workspace_id, document_id) REFERENCES evidence_documents (workspace_id, id)
);
CREATE INDEX new_hire_confirmation_documents_document
    ON new_hire_confirmation_documents (workspace_id, document_id);

-- What the records said when a recorded step was last seen done. After the person's first weeks, or
-- once they left, this stands: a policy sent a year later, or a laptop replaced since, does not
-- reopen it. A training completion withdrawn later does.
CREATE TABLE new_hire_step_results (
    workspace_id text NOT NULL,
    new_hire_id bigint NOT NULL,
    step text NOT NULL CHECK (step IN ('policies', 'trainings', 'screening', 'device')),
    completed_on date NOT NULL,
    deadline_on date NOT NULL,
    on_time boolean NOT NULL,
    -- How many policies or trainings it covered.
    total integer NOT NULL CHECK (total > 0),
    -- The device and its manager.
    detail text CHECK (length(detail) BETWEEN 1 AND 400),
    training_completion_ids bigint[] NOT NULL DEFAULT '{}',
    seen_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, new_hire_id, step),
    FOREIGN KEY (workspace_id, new_hire_id) REFERENCES new_hires (workspace_id, id)
);

-- The steps still open, for the work queue: a reading aid kept in step with what each checklist
-- derives, never evidence. A policy or training asked of the person is their own work and is
-- already in the queue as such; only one nobody assigned to them is listed here.
CREATE TABLE new_hire_open_steps (
    workspace_id text NOT NULL,
    new_hire_id bigint NOT NULL,
    -- `policies`, `trainings`, `screening`, `device` or `step:<id>`.
    step_key text NOT NULL CHECK (length(step_key) BETWEEN 3 AND 40),
    step_name text NOT NULL CHECK (length(step_name) BETWEEN 1 AND 160),
    -- The step's owner while they may still own it.
    owner_member_id text,
    deadline_on date NOT NULL,
    announced_at timestamptz,
    PRIMARY KEY (workspace_id, new_hire_id, step_key),
    FOREIGN KEY (workspace_id, new_hire_id) REFERENCES new_hires (workspace_id, id)
);

-- An overdue step is sent like any other due reminder. Restate each event list from the rule the
-- database holds now, so lists other migrations extended keep their entries.
DO $$
DECLARE
    c record;
BEGIN
    FOR c IN SELECT conrelid::regclass AS tbl, conname, pg_get_expr(conbin, conrelid) AS rule
        FROM pg_constraint
        WHERE (conrelid = 'notification_events'::regclass AND conname = 'notification_events_event_kind_check')
           OR (conrelid = 'in_app_notifications'::regclass AND conname = 'in_app_notifications_event_kind_check')
           OR (conrelid = 'notification_deliveries'::regclass AND conname = 'notification_deliveries_event_check')
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK ((%s) OR %s = ''new_hire_overdue'')',
            c.tbl, c.conname, c.conname, c.rule,
            CASE WHEN c.tbl = 'notification_deliveries'::regclass THEN 'event' ELSE 'event_kind' END);
    END LOOP;
END $$;
