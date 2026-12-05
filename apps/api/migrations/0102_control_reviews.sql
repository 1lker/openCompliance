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
    -- For a control without a review interval, the review decides when the next one is due: the day
    -- it names, or no day at all when it leaves the date empty. A review that does not decide keeps
    -- the date the control already reads.
    sets_next_review boolean NOT NULL DEFAULT false,
    next_review_on date CHECK (next_review_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    reviewed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    reviewed_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, control_id, reviewed_by_member_id, request_id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id, result_revision)
        REFERENCES program_control_revisions (workspace_id, control_id, revision),
    CHECK ((outcome IN ('changed', 'not_applicable')) = (result_revision IS NOT NULL)),
    CHECK (result_revision IS NULL OR result_revision = revision + 1),
    CHECK (sets_next_review OR next_review_on IS NULL)
);

CREATE INDEX program_control_reviews_recent
    ON program_control_reviews (workspace_id, control_id, reviewed_at DESC, id DESC);

-- The only definition of when a control's next review is due, or null when it has none: with a
-- review interval, the UTC day of its latest review plus the interval; without one, the day the
-- latest review that decided it set (null when that review left the date empty), or when no review
-- decided it, the next review date its definition stores. A review that leaves the date out decides
-- nothing, so the date an earlier review set stands.
CREATE FUNCTION program_control_review_due_on(workspace text, control bigint, stored date)
RETURNS date LANGUAGE sql STABLE AS $$
    SELECT CASE
        WHEN schedule.review_interval_months IS NOT NULL AND latest.id IS NOT NULL
            THEN ((latest.reviewed_at AT TIME ZONE 'UTC')::date
                  + make_interval(months => schedule.review_interval_months))::date
        WHEN decided.id IS NOT NULL THEN decided.next_review_on
        ELSE stored
    END
    FROM program_controls schedule
    LEFT JOIN LATERAL (
        SELECT review.id, review.reviewed_at
        FROM program_control_reviews review
        WHERE (review.workspace_id, review.control_id) = (schedule.workspace_id, schedule.id)
        ORDER BY review.reviewed_at DESC, review.id DESC
        LIMIT 1
    ) latest ON TRUE
    LEFT JOIN LATERAL (
        SELECT review.id, review.next_review_on
        FROM program_control_reviews review
        WHERE (review.workspace_id, review.control_id) = (schedule.workspace_id, schedule.id)
          AND review.sets_next_review
        ORDER BY review.reviewed_at DESC, review.id DESC
        LIMIT 1
    ) decided ON TRUE
    WHERE (schedule.workspace_id, schedule.id) = (workspace, control)
$$;

-- The last day a review may fall due: the end of the range every control date keeps
-- (`program_controls.next_review_on`).
CREATE FUNCTION program_control_review_last_due_on() RETURNS date
LANGUAGE sql IMMUTABLE AS $$
    SELECT DATE '9999-12-31'
$$;

-- The longest interval a control may take: whole months from today (UTC) to the last due day, so
-- a review recorded today still falls due within the range. The last due day ends its month, so no
-- shorter month cuts the span.
CREATE FUNCTION program_control_review_interval_max() RETURNS integer
LANGUAGE sql STABLE AS $$
    SELECT ((EXTRACT(YEAR FROM bounds.last) - EXTRACT(YEAR FROM bounds.today)) * 12
            + EXTRACT(MONTH FROM bounds.last) - EXTRACT(MONTH FROM bounds.today))::integer
    FROM (SELECT program_control_review_last_due_on() AS last,
                 (statement_timestamp() AT TIME ZONE 'UTC')::date AS today) bounds
$$;

-- No control's next review falls due after the last due day: checked when a review is recorded and
-- when an interval changes.
CREATE FUNCTION program_control_review_require_due_in_range(workspace text, control bigint)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF program_control_review_due_on(workspace, control, NULL) > program_control_review_last_due_on() THEN
        RAISE EXCEPTION 'the next review of control % would fall due after the last due day', control
            USING ERRCODE = 'check_violation', CONSTRAINT = 'program_control_review_due_in_range';
    END IF;
END
$$;

CREATE FUNCTION program_control_review_recorded_in_range() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM program_control_review_require_due_in_range(NEW.workspace_id, NEW.control_id);
    RETURN NULL;
END
$$;

CREATE TRIGGER program_control_review_due_in_range
    AFTER INSERT ON program_control_reviews
    FOR EACH ROW EXECUTE FUNCTION program_control_review_recorded_in_range();

CREATE FUNCTION program_control_review_interval_in_range() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM program_control_review_require_due_in_range(NEW.workspace_id, NEW.id);
    RETURN NULL;
END
$$;

CREATE TRIGGER program_control_review_interval_in_range
    AFTER UPDATE OF review_interval_months ON program_controls
    FOR EACH ROW EXECUTE FUNCTION program_control_review_interval_in_range();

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
