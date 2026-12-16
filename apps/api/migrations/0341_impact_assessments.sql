-- Historical sign-offs predate the residual risk field. Never infer a conclusion for them.
ALTER TABLE processing_activity_dpias ADD COLUMN residual_risk text
    CHECK (length(btrim(residual_risk)) BETWEEN 1 AND 16000);

CREATE TABLE vendor_transfer_assessments (
    workspace_id text NOT NULL,
    vendor_id bigint NOT NULL,
    vendor_revision integer NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    destination text NOT NULL CHECK (destination ~ '^[A-Z]{2}$'),
    description text NOT NULL CHECK (length(btrim(description)) BETWEEN 1 AND 2000),
    mechanism text NOT NULL CHECK (length(btrim(mechanism)) BETWEEN 1 AND 2000),
    risks text NOT NULL CHECK (length(btrim(risks)) BETWEEN 1 AND 2000),
    safeguards text NOT NULL CHECK (length(btrim(safeguards)) BETWEEN 1 AND 2000),
    residual_risk text NOT NULL CHECK (length(btrim(residual_risk)) BETWEEN 1 AND 2000),
    decision text NOT NULL CHECK (decision IN ('proceed', 'suspend')),
    recorded_by_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL,
    PRIMARY KEY (workspace_id, vendor_id, id),
    FOREIGN KEY (workspace_id, vendor_id, vendor_revision)
        REFERENCES vendor_revisions (workspace_id, vendor_id, revision),
    UNIQUE (workspace_id, vendor_id, recorded_by_member_id, request_id)
);
