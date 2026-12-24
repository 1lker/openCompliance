-- Reports to authorities under laws other than the GDPR (0152 holds the 72 hours of GDPR Article 33):
-- - whether a law's reporting duty applies to an incident, which a person decides, and the moments its
--   deadlines count from;
-- - one row per report the law asks for, with the deadline worked out when the row was last saved, and
--   when the report was sent.
-- The deadlines themselves are data in the application (audit crate, incidents/reporting/laws.rs). A stored
-- `due_at` keeps the deadline an incident was counted with when a law changes later.

CREATE TYPE incident_reporting_law AS ENUM ('nis2', 'dora');
CREATE TYPE incident_reporting_decision AS ENUM ('applies', 'not_applicable');
CREATE TYPE incident_authority_report AS ENUM (
    'early_warning',
    'incident_notification',
    'progress_report',
    'initial_notification',
    'intermediate_report',
    'final_report'
);

CREATE TABLE incident_reporting_duties (
    workspace_id text NOT NULL,
    incident_id bigint NOT NULL,
    law incident_reporting_law NOT NULL,
    decision incident_reporting_decision NOT NULL,
    reason text CHECK (reason IS NULL OR length(reason) BETWEEN 1 AND 2000),
    aware_at timestamptz,
    -- DORA: when the incident was classified as major.
    classified_at timestamptz,
    -- NIS2: the incident affects a trust service, whose provider has a shorter limit.
    trust_service boolean NOT NULL DEFAULT false,
    -- NIS2: when handling of an incident that was still ongoing at its progress report ended.
    handled_at timestamptz,
    decided_by_member_id text NOT NULL,
    decided_at timestamptz NOT NULL,
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (workspace_id, incident_id, law),
    FOREIGN KEY (workspace_id, incident_id) REFERENCES incidents (workspace_id, id),
    CHECK (decision <> 'applies' OR aware_at IS NOT NULL),
    CHECK (decision <> 'applies' OR law <> 'dora' OR classified_at IS NOT NULL),
    CHECK (classified_at IS NULL OR (law = 'dora' AND classified_at >= aware_at)),
    CHECK (handled_at IS NULL OR (law = 'nis2' AND handled_at >= aware_at)),
    CHECK (NOT trust_service OR law = 'nis2')
);

CREATE TABLE incident_authority_reports (
    workspace_id text NOT NULL,
    incident_id bigint NOT NULL,
    law incident_reporting_law NOT NULL,
    report incident_authority_report NOT NULL,
    due_at timestamptz,
    submitted_at timestamptz,
    -- DORA: the latest updated intermediate report, which the final report's month counts from.
    latest_update_at timestamptz,
    reference text CHECK (reference IS NULL OR length(reference) BETWEEN 1 AND 160),
    delay_reason text CHECK (delay_reason IS NULL OR length(delay_reason) BETWEEN 1 AND 2000),
    recorded_by_member_id text,
    recorded_at timestamptz,
    PRIMARY KEY (workspace_id, incident_id, law, report),
    FOREIGN KEY (workspace_id, incident_id, law)
        REFERENCES incident_reporting_duties (workspace_id, incident_id, law),
    CHECK ((submitted_at IS NULL) = (recorded_at IS NULL)),
    CHECK ((submitted_at IS NULL) = (recorded_by_member_id IS NULL)),
    CHECK (submitted_at IS NOT NULL OR (reference IS NULL AND delay_reason IS NULL)),
    CHECK (latest_update_at IS NULL OR (report = 'intermediate_report' AND latest_update_at >= submitted_at))
);

-- The reports still to be sent, for My work and the register.
CREATE INDEX incident_authority_reports_open
    ON incident_authority_reports (workspace_id, incident_id, due_at) WHERE submitted_at IS NULL;
