-- Business impact analysis: a third kind of governance record. A process keeps what happens when it
-- stops, how long that is tolerable and its recovery targets in `details`, and the assets it runs
-- on in `links`. An exercise can name the process it rehearsed.
ALTER TABLE governance_revisions
    DROP CONSTRAINT governance_revisions_kind_check,
    DROP CONSTRAINT governance_revisions_check,
    ADD CONSTRAINT governance_revisions_kind_check CHECK (kind IN ('obligation', 'ai_system', 'process')),
    ADD CONSTRAINT governance_revisions_check CHECK (CASE kind
        WHEN 'obligation' THEN
            num_nonnulls(source, requirement) = 2 AND num_nonnulls(provider, purpose, risk_category, data_used) = 0
        WHEN 'ai_system' THEN
            num_nonnulls(source, requirement) = 0 AND num_nonnulls(provider, purpose, risk_category, data_used) = 4
        ELSE num_nonnulls(source, requirement, provider, purpose, risk_category, data_used) = 0
            AND details IS NOT NULL END);

-- The revision is the one current when the process was named: the targets the exercise started from.
ALTER TABLE incident_exercises
    ADD COLUMN process_record_id bigint,
    ADD COLUMN process_revision integer,
    ADD CONSTRAINT incident_exercises_process_check
        CHECK ((process_record_id IS NULL) = (process_revision IS NULL)),
    ADD CONSTRAINT incident_exercises_process_fkey
        FOREIGN KEY (workspace_id, process_record_id, process_revision)
        REFERENCES governance_revisions (workspace_id, record_id, revision);

CREATE INDEX incident_exercises_by_process
    ON incident_exercises (workspace_id, process_record_id, started_at DESC)
    WHERE process_record_id IS NOT NULL;
