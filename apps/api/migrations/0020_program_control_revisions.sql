CREATE TABLE program_control_revisions (
    workspace_id text NOT NULL,
    control_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision >= 2),
    definition jsonb NOT NULL CHECK (jsonb_typeof(definition) = 'object'),
    revised_by_member_id text NOT NULL,
    revised_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, control_id, revision),
    UNIQUE (workspace_id, control_id, revised_by_member_id, request_id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id)
);
