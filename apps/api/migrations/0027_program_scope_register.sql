CREATE TYPE program_scope_kind AS ENUM ('system', 'entity', 'environment');

CREATE TABLE program_scope_entries (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    kind program_scope_kind NOT NULL,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    description text NOT NULL CHECK (length(description) BETWEEN 1 AND 1000),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    created_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id)
);

CREATE TABLE control_scope_links (
    workspace_id text NOT NULL,
    control_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    control_revision integer NOT NULL CHECK (control_revision > 0),
    scope_entry_id bigint NOT NULL,
    linked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    linked_by_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, control_id, id),
    UNIQUE (workspace_id, control_id, control_revision, scope_entry_id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id),
    FOREIGN KEY (workspace_id, scope_entry_id) REFERENCES program_scope_entries (workspace_id, id)
);
