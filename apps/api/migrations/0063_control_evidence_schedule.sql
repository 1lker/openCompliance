-- How each control is evidenced and how often. Later revisions carry the same keys in their
-- definition document; these columns hold the values of the original definition.
ALTER TABLE program_controls
    ADD COLUMN evidence_cadence text CHECK (evidence_cadence IN (
        'continuous_automated', 'periodic_manual', 'event_driven', 'one_time_design'
    )),
    ADD COLUMN evidence_interval text CHECK (evidence_interval IN (
        'monthly', 'quarterly', 'half_yearly', 'yearly'
    )),
    ADD COLUMN evidence_grace_days integer CHECK (evidence_grace_days >= 0),
    ADD COLUMN evidence_assignee_member_id text,
    ADD CONSTRAINT program_controls_evidence_schedule_check CHECK (
        (evidence_cadence IS NOT DISTINCT FROM 'periodic_manual') = (evidence_interval IS NOT NULL)
        AND (evidence_interval IS NOT NULL OR (evidence_grace_days IS NULL AND evidence_assignee_member_id IS NULL))
    );

-- The calendar period of an interval that contains a day: months, quarters, half years and
-- years start on the first day of the calendar unit. The range is half-open.
CREATE FUNCTION control_evidence_period(evidence_interval text, day date) RETURNS daterange
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT daterange(period.start, (period.start + period.length)::date, '[)')
    FROM (
        SELECT CASE evidence_interval
                   WHEN 'monthly' THEN date_trunc('month', day::timestamp)::date
                   WHEN 'quarterly' THEN date_trunc('quarter', day::timestamp)::date
                   WHEN 'half_yearly' THEN make_date(
                       extract(year FROM day)::integer,
                       CASE WHEN extract(month FROM day) <= 6 THEN 1 ELSE 7 END,
                       1
                   )
                   WHEN 'yearly' THEN date_trunc('year', day::timestamp)::date
               END AS start,
               CASE evidence_interval
                   WHEN 'monthly' THEN interval '1 month'
                   WHEN 'quarterly' THEN interval '3 months'
                   WHEN 'half_yearly' THEN interval '6 months'
                   WHEN 'yearly' THEN interval '1 year'
               END AS length
    ) period
$$;

-- The calendar periods of a control's evidence schedule that start on or before `through`,
-- oldest first. Each definition (the original one, then every revision) is in force from the
-- day it was recorded until the day the next one was recorded. A schedule set while no period
-- is under way starts with the calendar period containing the day it was set. Its interval
-- cuts every period that starts by the day the next definition was recorded. While a schedule
-- is in force the periods are contiguous: every day belongs to exactly one period. When the
-- interval changes, the period under way keeps its end date and the next period starts the day
-- after it under the new interval, ending at that interval's next calendar boundary; full
-- periods of the new interval follow. History is never re-cut. Periods are worked out from the
-- definitions alone and only cut off at `through`, so a control always has the same periods and
-- an earlier `through` returns a prefix of a later one.
CREATE FUNCTION control_evidence_schedule_periods(workspace text, control bigint, through date)
RETURNS SETOF daterange LANGUAGE plpgsql STABLE AS $$
DECLARE
    schedule record;
    listed_until date;
    period daterange;
BEGIN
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
        CONTINUE WHEN schedule.evidence_interval IS NULL;
        period := control_evidence_period(schedule.evidence_interval, schedule.effective_on);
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

-- What an evidence record covers: a period (from, to) or, without one, its as-of date. The
-- evidence date is when the activity happened, so a covered period always contains it.
-- After valid_until the record no longer counts as current evidence.
ALTER TABLE control_manual_evidence
    ADD COLUMN covers_from date CHECK (covers_from BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    ADD COLUMN covers_to date CHECK (covers_to BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    ADD COLUMN valid_until date CHECK (valid_until BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    ADD CONSTRAINT control_manual_evidence_covered_period_check CHECK (
        (covers_from IS NULL) = (covers_to IS NULL)
        AND covers_from <= evidence_on AND evidence_on <= covers_to
    ),
    ADD CONSTRAINT control_manual_evidence_validity_check CHECK (valid_until >= evidence_on);

-- The calendar period an evidence request asks for. One request per control and period, and
-- requested periods of one control never overlap, even after its interval changes. Control IDs
-- are identity values unique across workspaces, so a single-point range of the control ID
-- scopes the overlap rule to one control without the btree_gist extension.
CREATE TABLE control_evidence_request_periods (
    workspace_id text NOT NULL,
    control_id bigint NOT NULL,
    evidence_request_id bigint NOT NULL,
    period_start date NOT NULL,
    period_end date NOT NULL,
    -- Set when the named assignee was no longer an active operator and the control owner got the request.
    reassigned_from_member_id text,
    PRIMARY KEY (workspace_id, control_id, evidence_request_id),
    UNIQUE (workspace_id, control_id, period_start),
    CHECK (period_start <= period_end),
    EXCLUDE USING gist (
        int8range(control_id, control_id, '[]') WITH &&,
        daterange(period_start, period_end, '[]') WITH &&
    ),
    FOREIGN KEY (workspace_id, control_id, evidence_request_id)
        REFERENCES control_evidence_requests (workspace_id, control_id, id)
);
