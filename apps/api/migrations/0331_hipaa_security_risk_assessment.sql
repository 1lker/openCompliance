-- HIPAA Security Rule risk assessments (45 CFR 164.308(a)(1)(ii)(A)). An assessment has numbered
-- versions; only the newest one takes answers, and only until it is completed. A new version starts
-- from a copy of the answers of the completed one before it. The safeguards and threats are a
-- catalogue compiled into the server, so the rows name them by their stable reference.
CREATE TABLE hipaa_sra_assessments (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    created_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id)
);

CREATE TABLE hipaa_sra_versions (
    workspace_id text NOT NULL,
    assessment_id bigint NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    opened_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    opened_by_member_id text NOT NULL,
    -- The request that started a later version; version 1 starts with its assessment.
    request_id text,
    completed_at timestamptz,
    completed_by_member_id text,
    PRIMARY KEY (workspace_id, assessment_id, version),
    FOREIGN KEY (workspace_id, assessment_id) REFERENCES hipaa_sra_assessments (workspace_id, id),
    UNIQUE (workspace_id, opened_by_member_id, request_id),
    CHECK ((version = 1) = (request_id IS NULL)),
    CHECK ((completed_at IS NULL) = (completed_by_member_id IS NULL))
);

-- At most one version of an assessment is open at a time.
CREATE UNIQUE INDEX hipaa_sra_versions_one_open
    ON hipaa_sra_versions (workspace_id, assessment_id) WHERE completed_at IS NULL;

CREATE TABLE hipaa_sra_safeguard_answers (
    workspace_id text NOT NULL,
    assessment_id bigint NOT NULL,
    version integer NOT NULL,
    safeguard_id text NOT NULL CHECK (length(safeguard_id) BETWEEN 1 AND 64),
    status text NOT NULL CHECK (status IN ('implemented', 'partial', 'not_implemented', 'not_applicable')),
    note text NOT NULL CHECK (length(note) <= 2000),
    answered_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    answered_by_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, assessment_id, version, safeguard_id),
    FOREIGN KEY (workspace_id, assessment_id, version)
        REFERENCES hipaa_sra_versions (workspace_id, assessment_id, version)
);

CREATE TABLE hipaa_sra_threat_ratings (
    workspace_id text NOT NULL,
    assessment_id bigint NOT NULL,
    version integer NOT NULL,
    threat_key text NOT NULL CHECK (length(threat_key) BETWEEN 1 AND 64),
    applicable boolean NOT NULL,
    likelihood smallint CHECK (likelihood BETWEEN 1 AND 5),
    impact smallint CHECK (impact BETWEEN 1 AND 5),
    note text NOT NULL CHECK (length(note) <= 2000),
    -- A risk of the same workspace's register; the register itself is never written from here.
    risk_id bigint,
    rated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    rated_by_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, assessment_id, version, threat_key),
    FOREIGN KEY (workspace_id, assessment_id, version)
        REFERENCES hipaa_sra_versions (workspace_id, assessment_id, version),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id),
    CHECK (NOT applicable OR (likelihood IS NOT NULL AND impact IS NOT NULL))
);

CREATE INDEX hipaa_sra_threat_ratings_risk
    ON hipaa_sra_threat_ratings (workspace_id, risk_id) WHERE risk_id IS NOT NULL;

-- Preserve all previously admitted event kinds, including concurrent feature migrations, and admit the
-- assessment writes.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L, %L, %L, %L))',
        previous_check, 'hipaa_sra_assessment_created', 'hipaa_sra_version_completed', 'hipaa_sra_version_started',
        'hipaa_sra_risk_linked', 'hipaa_sra_exported'
    );
END;
$$;
