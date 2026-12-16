-- Incident response and recovery exercises (#1065): the record behind a business continuity claim.
-- - one exercise record per incident marked as an exercise: type, scenario, participants, dates,
--   recovery time and recovery point targets with the measured results (or why one was not
--   measured), what was restored, the output of a restore verification, and the approval;
-- - per workspace, how often each exercise type is due.
-- Findings and corrective actions stay the incident's closing review and its follow-up items, and
-- the timeline stays append-only (0152).

CREATE TABLE incident_exercises (
    workspace_id text NOT NULL,
    incident_id bigint NOT NULL,
    exercise_type text NOT NULL
        CHECK (exercise_type IN ('tabletop', 'technical_restore', 'failover')),
    scenario text NOT NULL CHECK (length(scenario) BETWEEN 1 AND 2000),
    participants text[] NOT NULL DEFAULT ARRAY[]::text[],
    started_at timestamptz NOT NULL,
    ended_at timestamptz CHECK (ended_at IS NULL OR ended_at >= started_at),
    -- Targets come from the continuity plan; all four figures are whole minutes.
    rto_target_minutes integer CHECK (rto_target_minutes IS NULL OR rto_target_minutes BETWEEN 0 AND 5256000),
    rto_measured_minutes integer CHECK (rto_measured_minutes IS NULL OR rto_measured_minutes BETWEEN 0 AND 5256000),
    rto_not_measured_reason text
        CHECK (rto_not_measured_reason IS NULL OR length(rto_not_measured_reason) BETWEEN 1 AND 2000),
    rpo_target_minutes integer CHECK (rpo_target_minutes IS NULL OR rpo_target_minutes BETWEEN 0 AND 5256000),
    rpo_measured_minutes integer CHECK (rpo_measured_minutes IS NULL OR rpo_measured_minutes BETWEEN 0 AND 5256000),
    rpo_not_measured_reason text
        CHECK (rpo_not_measured_reason IS NULL OR length(rpo_not_measured_reason) BETWEEN 1 AND 2000),
    restored_summary text CHECK (restored_summary IS NULL OR length(restored_summary) BETWEEN 1 AND 2000),
    restore_verification_output text
        CHECK (restore_verification_output IS NULL OR length(restore_verification_output) BETWEEN 1 AND 20000),
    approved_by_member_id text,
    approved_at timestamptz,
    approval_note text CHECK (approval_note IS NULL OR length(approval_note) BETWEEN 1 AND 2000),
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, incident_id),
    FOREIGN KEY (workspace_id, incident_id) REFERENCES incidents (workspace_id, id),
    -- A result is a measurement or the reason there is none, never both.
    CHECK (rto_measured_minutes IS NULL OR rto_not_measured_reason IS NULL),
    CHECK (rpo_measured_minutes IS NULL OR rpo_not_measured_reason IS NULL),
    CHECK ((approved_by_member_id IS NULL) = (approved_at IS NULL)),
    CHECK (approval_note IS NULL OR approved_at IS NOT NULL)
);

CREATE INDEX incident_exercises_by_type
    ON incident_exercises (workspace_id, exercise_type);

-- Months between exercises of each type, keyed by exercise type; a type without a key has no schedule.
ALTER TABLE incident_workspace_settings
    ADD COLUMN exercise_intervals jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(exercise_intervals) = 'object');
