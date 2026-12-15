-- Free-form tasks program management writes for anyone who takes assigned work, outside any check,
-- finding or review. A repeating task opens its next occurrence when it is completed. "Not
-- relevant" closes a task with a written justification and ends its series.
CREATE TABLE ad_hoc_tasks (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    details text CHECK (length(details) BETWEEN 1 AND 2000),
    owner_member_id text NOT NULL CHECK (length(owner_member_id) BETWEEN 1 AND 128),
    due_on date NOT NULL CHECK (due_on BETWEEN DATE '2000-01-01' AND DATE '9999-12-31'),
    repeat text NOT NULL CHECK (repeat IN ('none', 'weekly', 'monthly', 'quarterly', 'yearly')),
    version integer NOT NULL DEFAULT 1 CHECK (version > 0),
    -- The occurrence this one follows in a repeating series; each has at most one successor.
    previous_task_id bigint,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_by text,
    updated_at timestamptz,
    outcome text CHECK (outcome IN ('done', 'not_relevant')),
    closure_note text CHECK (length(closure_note) BETWEEN 1 AND 2000),
    closed_by text,
    closed_at timestamptz,
    -- A task a member wrote carries their request ID; a next occurrence carries none.
    request_id text,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, previous_task_id),
    UNIQUE (workspace_id, created_by, request_id),
    FOREIGN KEY (workspace_id, previous_task_id) REFERENCES ad_hoc_tasks (workspace_id, id),
    CHECK ((previous_task_id IS NULL) = (request_id IS NOT NULL)),
    CHECK ((updated_by IS NULL) = (updated_at IS NULL)),
    CHECK ((outcome IS NULL) = (closed_by IS NULL) AND (outcome IS NULL) = (closed_at IS NULL)),
    CHECK (outcome IS NOT NULL OR closure_note IS NULL),
    CHECK (outcome IS DISTINCT FROM 'not_relevant' OR closure_note IS NOT NULL)
);

CREATE INDEX ad_hoc_tasks_open ON ad_hoc_tasks (workspace_id, owner_member_id, due_on)
    WHERE outcome IS NULL;

-- A remediation task closed by decision may be closed as not relevant, with the decision's note as
-- its justification. Only sources that already close by decision qualify: a check or a finding
-- never stops failing because someone called it not relevant.
ALTER TABLE remediation_tasks
    ADD COLUMN closed_not_relevant boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT remediation_tasks_not_relevant CHECK (
        NOT closed_not_relevant
        OR (closure_note IS NOT NULL
            AND source_kind IN ('vendor_finding', 'control_review', 'data_subject_request'))
    );

-- Preserve all previously admitted event kinds, including concurrent feature migrations, and admit the
-- free-form task writes and the not-relevant closures.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L))',
        previous_check, 'ad_hoc_task_recorded', 'work_marked_not_relevant'
    );
END;
$$;
