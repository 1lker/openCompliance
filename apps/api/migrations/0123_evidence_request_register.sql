-- Bulk actions from the evidence register. One row per batch keeps the request ID the client
-- sent, a digest of what it asked for and the answer it got, so an exact retry gets the same
-- answer and a reused request ID with other content is refused.
CREATE TABLE control_evidence_request_batches (
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    request_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('reassign', 'due_date')),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    result jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, member_id, request_id)
);

-- Every change of a request's due date, with who changed it, when and why. The request keeps
-- only its current due date.
CREATE TABLE control_evidence_request_due_changes (
    workspace_id text NOT NULL,
    control_id bigint NOT NULL,
    evidence_request_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    from_due_on date NOT NULL,
    to_due_on date NOT NULL,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    changed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    changed_by_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, control_id, evidence_request_id, id),
    FOREIGN KEY (workspace_id, control_id, evidence_request_id)
        REFERENCES control_evidence_requests (workspace_id, control_id, id),
    CHECK (from_due_on <> to_due_on)
);

CREATE INDEX control_evidence_requests_register
    ON control_evidence_requests (workspace_id, due_on, control_id, id);
