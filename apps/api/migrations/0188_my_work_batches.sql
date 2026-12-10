-- Bulk actions from My work (assign owner and move due date). One row per batch keeps the request
-- ID the client sent, the batch kind, a digest of what it asked for and the answer it got, so an
-- exact retry gets the same answer and a reused request ID with other content is refused.
CREATE TABLE my_work_batches (
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    request_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('assign_owner', 'due_date')),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    result jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, member_id, request_id)
);
