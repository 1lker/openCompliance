-- The policy lifecycle on a given UTC day, from only the records made before a given time. A
-- framework's readiness as of a closed audit period's last day judges its policies with it, so a
-- revision reviewed, published or retired after that day does not change the figure.
--
-- The view program_policy_revision_lifecycle stays the only definition of the states: it is this
-- function on today, with every record.
CREATE FUNCTION program_policy_revision_lifecycle_on(on_day date, recorded_before timestamptz)
RETURNS TABLE (workspace_id text, policy_id bigint, revision integer, state policy_lifecycle_state)
LANGUAGE sql STABLE AS $$
SELECT draft.workspace_id, draft.policy_id, draft.revision,
    (CASE
        WHEN publication.revision IS NOT NULL AND policy.retired_at < recorded_before THEN 'retired'
        WHEN publication.effective_from > on_day THEN 'approved'
        WHEN publication.revision = in_force.revision THEN 'in_force'
        WHEN publication.revision IS NOT NULL THEN 'superseded'
        WHEN review.decision = 'approved' THEN 'approved'
        WHEN review.decision = 'changes_requested' THEN 'changes_requested'
        WHEN submission.revision IS NOT NULL THEN 'in_review'
        ELSE 'draft'
    END)::policy_lifecycle_state AS state
FROM program_policy_revisions draft
JOIN program_policies policy ON (policy.workspace_id, policy.id) = (draft.workspace_id, draft.policy_id)
LEFT JOIN program_policy_reviews review
    ON (review.workspace_id, review.policy_id, review.revision) = (draft.workspace_id, draft.policy_id, draft.revision)
   AND review.reviewed_at < recorded_before
LEFT JOIN program_policy_submissions submission
    ON (submission.workspace_id, submission.policy_id, submission.revision) = (draft.workspace_id, draft.policy_id, draft.revision)
   AND submission.submitted_at < recorded_before
LEFT JOIN program_policy_publications publication
    ON (publication.workspace_id, publication.policy_id, publication.revision) = (draft.workspace_id, draft.policy_id, draft.revision)
   AND publication.published_at < recorded_before
LEFT JOIN LATERAL (
    SELECT current.revision FROM program_policy_publications current
    WHERE (current.workspace_id, current.policy_id) = (draft.workspace_id, draft.policy_id)
      AND current.effective_from <= on_day AND current.published_at < recorded_before
    ORDER BY current.effective_from DESC, current.revision DESC LIMIT 1
) in_force ON TRUE
WHERE draft.created_at < recorded_before
$$;

CREATE OR REPLACE VIEW program_policy_revision_lifecycle AS
SELECT lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision, lifecycle.state
FROM program_policy_revision_lifecycle_on(
    (statement_timestamp() AT TIME ZONE 'UTC')::date, 'infinity'::timestamptz
) lifecycle;

-- A control's evidence schedule periods that start by `through`, from only the control
-- definitions recorded before a given time, by the rule of 0074. A framework's readiness as of a
-- closed audit period's last day lists them with it, so a schedule set or backfilled by 0074 on
-- or after the cut-off adds no period, and no control, to that audit period.
--
-- control_evidence_schedule_periods stays the only definition of the periods: it is this
-- function with every definition.
CREATE FUNCTION control_evidence_schedule_periods_on(
    workspace text, control bigint, through date, recorded_before timestamptz
)
RETURNS SETOF daterange LANGUAGE plpgsql STABLE AS $$
DECLARE
    schedule record;
    since date;
    listed_until date;
    period daterange;
BEGIN
    SELECT c.evidence_schedule_since INTO since
    FROM program_controls c
    WHERE (c.workspace_id, c.id) = (workspace, control);
    IF since IS NOT NULL AND (since::timestamp AT TIME ZONE 'UTC') >= recorded_before THEN
        RETURN;
    END IF;
    FOR schedule IN
        SELECT definition.evidence_interval,
               definition.effective_on,
               lead(definition.effective_on) OVER (ORDER BY definition.revision) AS ends_on
        FROM (
            SELECT 1 AS revision,
                   (c.created_at AT TIME ZONE 'UTC')::date AS effective_on,
                   CASE WHEN c.evidence_cadence = 'periodic_manual' THEN c.evidence_interval END AS evidence_interval
            FROM program_controls c
            WHERE (c.workspace_id, c.id) = (workspace, control)
              AND c.created_at < recorded_before
            UNION ALL
            SELECT r.revision,
                   (r.revised_at AT TIME ZONE 'UTC')::date,
                   CASE WHEN r.definition->>'evidenceCadence' = 'periodic_manual'
                        THEN r.definition->>'evidenceInterval' END
            FROM program_control_revisions r
            WHERE (r.workspace_id, r.control_id) = (workspace, control)
              AND r.revised_at < recorded_before
        ) definition
        ORDER BY definition.revision
    LOOP
        CONTINUE WHEN schedule.evidence_interval IS NULL OR schedule.ends_on < since;
        period := control_evidence_period(schedule.evidence_interval, greatest(schedule.effective_on, since));
        IF lower(period) < listed_until THEN
            period := daterange(
                listed_until,
                upper(control_evidence_period(schedule.evidence_interval, listed_until)),
                '[)'
            );
        END IF;
        WHILE schedule.ends_on IS NULL OR lower(period) <= schedule.ends_on LOOP
            -- Periods only move forward, so none after this one starts by `through`.
            IF lower(period) > through THEN
                RETURN;
            END IF;
            RETURN NEXT period;
            listed_until := upper(period);
            period := control_evidence_period(schedule.evidence_interval, upper(period));
        END LOOP;
    END LOOP;
END
$$;

CREATE OR REPLACE FUNCTION control_evidence_schedule_periods(workspace text, control bigint, through date)
RETURNS SETOF daterange LANGUAGE sql STABLE AS $$
SELECT control_evidence_schedule_periods_on(workspace, control, through, 'infinity'::timestamptz)
$$;
