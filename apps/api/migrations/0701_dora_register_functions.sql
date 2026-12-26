-- The functions of the financial entity that ICT services support (Implementing Regulation (EU)
-- 2024/2956, template B_06.01). Every save is a new revision of the whole list, so a number once
-- given to a function stays readable and is never given again.
CREATE TABLE dora_register_function_revisions (
    workspace_id text NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    items jsonb NOT NULL CHECK (jsonb_typeof(items) = 'array'),
    -- The highest number given so far, also to a function that was removed since.
    last_number integer NOT NULL CHECK (last_number >= 0),
    revised_by_member_id text NOT NULL,
    revised_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (length(request_digest) = 32),
    PRIMARY KEY (workspace_id, revision),
    UNIQUE (workspace_id, revised_by_member_id, request_id)
);
