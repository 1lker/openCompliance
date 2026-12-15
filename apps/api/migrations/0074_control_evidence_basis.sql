-- A policy is its own evidence type, and an automated control can name the test that checks it.
-- Later revisions carry the same keys in their definition document; these columns hold the
-- values of the original definition.
ALTER TABLE program_controls
    DROP CONSTRAINT program_controls_evidence_cadence_check,
    ADD CONSTRAINT program_controls_evidence_cadence_check CHECK (evidence_cadence IN (
        'continuous_automated', 'periodic_manual', 'event_driven', 'policy', 'one_time_design'
    )),
    ADD COLUMN automated_rule text CHECK (length(automated_rule) BETWEEN 1 AND 128),
    ADD CONSTRAINT program_controls_rule_needs_automated_type CHECK (
        automated_rule IS NULL OR evidence_cadence IS NOT DISTINCT FROM 'continuous_automated'
    ),
    -- Set on a control whose evidence schedule was filled in after the fact (below): the day
    -- that happened. Its periods start with the calendar period containing this day.
    ADD COLUMN evidence_schedule_since date;

-- As in 0063, except that a schedule filled in after the fact starts with the calendar period
-- containing the day it was filled in: definitions replaced before that day list no periods,
-- so periods that ended before the control had a schedule are never gaps.
CREATE OR REPLACE FUNCTION control_evidence_schedule_periods(workspace text, control bigint, through date)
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
            UNION ALL
            SELECT r.revision,
                   (r.revised_at AT TIME ZONE 'UTC')::date,
                   CASE WHEN r.definition->>'evidenceCadence' = 'periodic_manual'
                        THEN r.definition->>'evidenceInterval' END
            FROM program_control_revisions r
            WHERE (r.workspace_id, r.control_id) = (workspace, control)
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

-- Controls adopted from the starter library that nobody has given an evidence type take the
-- type their library entry had when they were adopted, on the original definition and on every
-- revision. Recurring evidence is collected every review interval of the entry, starting with
-- the period under way today. The words map as in `EvidenceType::cadence`.
WITH adopted AS (
    SELECT c.workspace_id, c.id,
           CASE e.library_entry->>'evidenceType'
               WHEN 'automated_rule' THEN 'continuous_automated'
               WHEN 'recurring_manual_evidence' THEN 'periodic_manual'
               WHEN 'policy' THEN 'policy'
               WHEN 'record' THEN 'event_driven'
           END AS cadence,
           e.library_entry->>'reviewInterval' AS review_interval,
           e.library_entry->>'automatedRule' AS rule
    FROM program_controls c
    JOIN control_adoption_entries e ON (e.workspace_id, e.control_id) = (c.workspace_id, c.id)
    WHERE c.evidence_cadence IS NULL
      AND NOT EXISTS (
          SELECT 1 FROM program_control_revisions r
          WHERE (r.workspace_id, r.control_id) = (c.workspace_id, c.id)
            AND r.definition->>'evidenceCadence' IS NOT NULL
      )
), typed AS (
    SELECT workspace_id, id, cadence,
           CASE WHEN cadence = 'periodic_manual' THEN review_interval END AS evidence_interval,
           CASE WHEN cadence = 'continuous_automated' THEN rule END AS automated_rule
    FROM adopted
    WHERE cadence IS NOT NULL
      AND (cadence <> 'periodic_manual' OR review_interval IN ('monthly', 'quarterly', 'half_yearly', 'yearly'))
), filled AS (
    UPDATE program_controls c
    SET evidence_cadence = typed.cadence,
        evidence_interval = typed.evidence_interval,
        automated_rule = typed.automated_rule,
        evidence_schedule_since = CASE
            WHEN typed.cadence = 'periodic_manual' THEN (statement_timestamp() AT TIME ZONE 'UTC')::date
        END
    FROM typed
    WHERE (c.workspace_id, c.id) = (typed.workspace_id, typed.id)
    RETURNING c.workspace_id, c.id, c.evidence_cadence, c.evidence_interval, c.automated_rule
)
UPDATE program_control_revisions r
SET definition = r.definition || jsonb_build_object(
    'evidenceCadence', filled.evidence_cadence, 'evidenceInterval', filled.evidence_interval,
    'evidenceGraceDays', NULL, 'evidenceAssigneeMemberId', NULL, 'automatedRule', filled.automated_rule
)
FROM filled
WHERE (filled.workspace_id, filled.id) = (r.workspace_id, r.control_id);

-- Adopted controls an operator already made automated name the test their library entry names,
-- on every definition that is automated.
UPDATE program_controls c
SET automated_rule = e.library_entry->>'automatedRule'
FROM control_adoption_entries e
WHERE (e.workspace_id, e.control_id) = (c.workspace_id, c.id)
  AND c.evidence_cadence = 'continuous_automated'
  AND c.automated_rule IS NULL
  AND e.library_entry->>'automatedRule' IS NOT NULL;

UPDATE program_control_revisions r
SET definition = r.definition || jsonb_build_object('automatedRule', e.library_entry->>'automatedRule')
FROM control_adoption_entries e
WHERE (e.workspace_id, e.control_id) = (r.workspace_id, r.control_id)
  AND r.definition->>'evidenceCadence' = 'continuous_automated'
  AND r.definition->>'automatedRule' IS NULL
  AND e.library_entry->>'automatedRule' IS NOT NULL;
