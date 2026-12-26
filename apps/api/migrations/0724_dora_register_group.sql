-- The other companies of the financial entity's group, and the branches of all of them
-- (Implementing Regulation (EU) 2024/2956, templates B_01.02 and B_01.03). Every save is a new
-- revision of the whole list, so a number that contracts name is never given again.
CREATE TABLE dora_register_group_revisions (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    revision integer NOT NULL CHECK (revision > 0),
    items jsonb NOT NULL CHECK (jsonb_typeof(items) = 'array'),
    -- The highest number given so far, also to a company or branch that was removed since.
    last_number integer NOT NULL CHECK (last_number >= 0),
    revised_by_member_id text NOT NULL,
    revised_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (length(request_digest) = 32),
    PRIMARY KEY (workspace_id, revision),
    UNIQUE (workspace_id, revised_by_member_id, request_id)
);

-- Deleting a workspace for good reaches the tables tied to it by foreign keys. The register's
-- entity (0696) and functions (0701) had none: what an already deleted workspace left goes first.
DELETE FROM dora_register_entity_revisions r
    WHERE NOT EXISTS (SELECT 1 FROM workspaces w WHERE w.id = r.workspace_id);
DELETE FROM dora_register_function_revisions r
    WHERE NOT EXISTS (SELECT 1 FROM workspaces w WHERE w.id = r.workspace_id);
ALTER TABLE dora_register_entity_revisions
    ADD FOREIGN KEY (workspace_id) REFERENCES workspaces (id);
ALTER TABLE dora_register_function_revisions
    ADD FOREIGN KEY (workspace_id) REFERENCES workspaces (id);
