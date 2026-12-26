-- The other companies of the financial entity's group, and the branches of all of them
-- (Implementing Regulation (EU) 2024/2956, templates B_01.02 and B_01.03). Every save is a new
-- revision of the whole list, so a number that contracts name is never given again.
CREATE TABLE dora_register_group_revisions (
    workspace_id text NOT NULL,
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
