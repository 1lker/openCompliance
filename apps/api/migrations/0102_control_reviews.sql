-- Each control is reviewed on its own schedule. A review records who reviewed which revision,
-- when, with what outcome and note. "Changed" and "not applicable any more" record the revision the
-- review made; "needs work" opens a remediation task. Editing a control is not a review.

-- Months between reviews, set per control by an operator. Without one, the control keeps the next
-- review date its definition stores.
ALTER TABLE program_controls
    ADD COLUMN review_interval_months integer CHECK (review_interval_months > 0);

CREATE TYPE control_review_outcome AS ENUM ('confirmed_unchanged', 'changed', 'not_applicable', 'needs_work');

CREATE TABLE program_control_reviews (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    control_id bigint NOT NULL,
    -- The revision that was reviewed.
    revision integer NOT NULL CHECK (revision > 0),
    outcome control_review_outcome NOT NULL,
    note text NOT NULL CHECK (length(note) BETWEEN 1 AND 2000),
    -- The revision the review recorded: the changed definition, or the exclusion with its reason.
    result_revision integer,
    reviewed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    reviewed_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, control_id, reviewed_by_member_id, request_id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id, result_revision)
        REFERENCES program_control_revisions (workspace_id, control_id, revision),
    CHECK ((outcome IN ('changed', 'not_applicable')) = (result_revision IS NOT NULL)),
    CHECK (result_revision IS NULL OR result_revision = revision + 1)
);

CREATE INDEX program_control_reviews_recent
    ON program_control_reviews (workspace_id, control_id, reviewed_at DESC, id DESC);

-- The only definition of when a control's next review is due: with a review interval, the UTC day
-- of its latest review plus the interval; without an interval, or before its first review, the
-- next review date its definition stores.
CREATE FUNCTION program_control_review_due_on(workspace text, control bigint, stored date)
RETURNS date LANGUAGE sql STABLE AS $$
    SELECT COALESCE((
        SELECT ((review.reviewed_at AT TIME ZONE 'UTC')::date
                + make_interval(months => schedule.review_interval_months))::date
        FROM program_controls schedule
        JOIN program_control_reviews review
          ON (review.workspace_id, review.control_id) = (schedule.workspace_id, schedule.id)
        WHERE (schedule.workspace_id, schedule.id) = (workspace, control)
          AND schedule.review_interval_months IS NOT NULL
        ORDER BY review.reviewed_at DESC, review.id DESC
        LIMIT 1
    ), stored)
$$;

-- A "needs work" review opens a remediation task named by the review. No run can prove such a
-- fix, so the task closes by an operator's recorded decision with a note, as a vendor finding's
-- does. Every other source keeps its rules.
ALTER TABLE remediation_tasks
    DROP CONSTRAINT remediation_tasks_source,
    ADD CONSTRAINT remediation_tasks_source CHECK (
        (source_kind = 'github_scheduled_check'
         AND failure_run_id IS NOT NULL AND failure_check_id IS NOT NULL AND source_id = failure_check_id)
        OR
        (source_kind = 'connector_check'
         AND failure_run_id IS NULL AND failure_check_id IS NOT NULL AND due_on IS NOT NULL)
        OR
        (source_kind IN ('review_disposition', 'external_finding', 'vendor_finding', 'control_review')
         AND failure_run_id IS NULL AND failure_check_id IS NULL AND due_on IS NOT NULL)
    ),
    DROP CONSTRAINT remediation_tasks_closure,
    ADD CONSTRAINT remediation_tasks_closure CHECK (
        (proof_check_id IS NULL AND proof_run_id IS NULL AND fix_document_id IS NULL AND closure_note IS NULL
         AND verified_by IS NULL AND verified_at IS NULL)
        OR
        (source_kind = 'github_scheduled_check' AND proof_run_id IS NOT NULL AND proof_check_id IS NOT NULL
         AND fix_document_id IS NULL AND closure_note IS NULL AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind IN ('review_disposition', 'external_finding')
         AND fix_document_id IS NOT NULL AND fix_document_version IS NOT NULL AND closure_note IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind IN ('vendor_finding', 'control_review')
         AND closure_note IS NOT NULL AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
    );

-- A review opens at most one task, ever.
CREATE UNIQUE INDEX remediation_tasks_one_per_control_review
    ON remediation_tasks (workspace_id, source_id) WHERE source_kind = 'control_review';
