CREATE TYPE statement_implementation_status AS ENUM ('not_implemented', 'in_progress', 'implemented');

CREATE TABLE program_applicability_statements (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    created_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id)
);

CREATE TABLE applicability_statement_entries (
    workspace_id text NOT NULL,
    statement_id bigint NOT NULL,
    control_id bigint NOT NULL,
    control_revision integer NOT NULL CHECK (control_revision > 0),
    -- The original control row holds revision 1.
    later_control_revision integer GENERATED ALWAYS AS (NULLIF(control_revision, 1)) STORED,
    rationale text CHECK (length(rationale) BETWEEN 1 AND 1000),
    implementation_status statement_implementation_status,
    PRIMARY KEY (workspace_id, statement_id, control_id),
    FOREIGN KEY (workspace_id, statement_id) REFERENCES program_applicability_statements (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id, later_control_revision)
        REFERENCES program_control_revisions (workspace_id, control_id, revision)
);
