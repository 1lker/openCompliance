-- Record each control's review interval in its revision definitions so interval changes appear in
-- revision history and earlier intervals remain reconstructible. `program_controls.review_interval_months`
-- continues to hold revision 1's interval (and serves as the fallback for legacy revisions whose
-- `definition` JSONB does not carry `reviewIntervalMonths`).

ALTER TABLE program_control_revisions
    ADD CONSTRAINT program_control_revisions_review_interval_check CHECK (
        (
            NOT (definition ? 'reviewIntervalMonths')
            OR jsonb_typeof(definition->'reviewIntervalMonths') = 'null'
            OR (
                jsonb_typeof(definition->'reviewIntervalMonths') = 'number'
                AND (definition->>'reviewIntervalMonths') ~ '^[1-9][0-9]*$'
                AND (definition->>'reviewIntervalMonths')::numeric <= 2147483647
            )
        )
        AND (
            NOT (definition ? 'previousReviewIntervalMonths')
            OR jsonb_typeof(definition->'previousReviewIntervalMonths') = 'null'
            OR (
                jsonb_typeof(definition->'previousReviewIntervalMonths') = 'number'
                AND (definition->>'previousReviewIntervalMonths') ~ '^[1-9][0-9]*$'
                AND (definition->>'previousReviewIntervalMonths')::numeric <= 2147483647
            )
        )
    );

CREATE OR REPLACE FUNCTION program_control_review_due_on(workspace text, control bigint, stored date)
RETURNS date LANGUAGE sql STABLE AS $$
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

CREATE FUNCTION program_control_revision_review_interval_in_range() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM program_control_review_require_due_in_range(NEW.workspace_id, NEW.control_id);
    RETURN NULL;
END
$$;

CREATE TRIGGER program_control_revision_review_interval_in_range
    AFTER INSERT OR UPDATE OF definition ON program_control_revisions
    FOR EACH ROW EXECUTE FUNCTION program_control_revision_review_interval_in_range();
