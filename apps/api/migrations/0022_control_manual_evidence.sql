CREATE TABLE control_manual_evidence (
    workspace_id text NOT NULL,
    control_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    control_revision integer NOT NULL CHECK (control_revision > 0),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    document_reference text NOT NULL CHECK (document_reference ~ '^[A-Za-z0-9._-]{1,160}$'),
    document_digest text NOT NULL CHECK (document_digest ~ '^sha256:[0-9a-f]{64}$'),
    evidence_on date NOT NULL CHECK (evidence_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    submitted_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, control_id, id),
    UNIQUE (workspace_id, control_id, submitted_by_member_id, request_id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id)
);
