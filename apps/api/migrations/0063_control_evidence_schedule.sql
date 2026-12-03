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
                   WHEN 'monthly' THEN date_trunc('month', day)::date
                   WHEN 'quarterly' THEN date_trunc('quarter', day)::date
                   WHEN 'half_yearly' THEN make_date(
                       extract(year FROM day)::integer,
                       CASE WHEN extract(month FROM day) <= 6 THEN 1 ELSE 7 END,
                       1
                   )
                   WHEN 'yearly' THEN date_trunc('year', day)::date
               END AS start,
               CASE evidence_interval
                   WHEN 'monthly' THEN interval '1 month'
                   WHEN 'quarterly' THEN interval '3 months'
                   WHEN 'half_yearly' THEN interval '6 months'
                   WHEN 'yearly' THEN interval '1 year'
               END AS length
    ) period
$$;

-- What an evidence record covers: a period (from, to) or, without one, its as-of date.
-- After valid_until the record no longer counts as current evidence.
ALTER TABLE control_manual_evidence
    ADD COLUMN covers_from date CHECK (covers_from BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    ADD COLUMN covers_to date CHECK (covers_to BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    ADD COLUMN valid_until date CHECK (valid_until BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    ADD CONSTRAINT control_manual_evidence_covered_period_check CHECK (
        (covers_from IS NULL) = (covers_to IS NULL) AND covers_from <= covers_to
    ),
    ADD CONSTRAINT control_manual_evidence_validity_check CHECK (valid_until >= evidence_on);

-- The calendar period an evidence request asks for. One request per control and period.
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
    FOREIGN KEY (workspace_id, control_id, evidence_request_id)
        REFERENCES control_evidence_requests (workspace_id, control_id, id)
);
