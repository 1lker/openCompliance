-- The day a control's next review falls due, as a table function. PostgreSQL makes it part of the
-- statement that reads it. program_control_review_due_on runs on its own for every control, about
-- 0.1 ms each: 0.2 s for a register of 2,000 controls, on every page sorted by next review.
CREATE FUNCTION program_control_review_schedule(workspace text, control bigint, stored date)
RETURNS TABLE (due_on date) LANGUAGE sql STABLE AS $$
    SELECT CASE
        WHEN effective.review_interval_months IS NOT NULL AND latest.id IS NOT NULL
            THEN ((latest.reviewed_at AT TIME ZONE 'UTC')::date
                  + make_interval(months => effective.review_interval_months))::date
        WHEN decided.id IS NOT NULL THEN decided.next_review_on
        ELSE stored
    END
    FROM program_controls schedule
    LEFT JOIN LATERAL (
        SELECT rev.definition
        FROM program_control_revisions rev
        WHERE (rev.workspace_id, rev.control_id) = (schedule.workspace_id, schedule.id)
        ORDER BY rev.revision DESC
        LIMIT 1
    ) latest_rev ON TRUE
    CROSS JOIN LATERAL (
        SELECT CASE
            WHEN latest_rev.definition IS NOT NULL AND latest_rev.definition ? 'reviewIntervalMonths'
                THEN (latest_rev.definition->>'reviewIntervalMonths')::integer
            ELSE schedule.review_interval_months
        END AS review_interval_months
    ) effective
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

-- The same rule for one control, so it is written once.
CREATE OR REPLACE FUNCTION program_control_review_due_on(workspace text, control bigint, stored date)
RETURNS date LANGUAGE sql STABLE AS $$
    SELECT schedule.due_on FROM program_control_review_schedule(workspace, control, stored) schedule
$$;
