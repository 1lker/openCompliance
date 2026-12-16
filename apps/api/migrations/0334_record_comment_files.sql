-- Files a comment's author attaches to it: a screenshot, a PDF, a CSV. The bytes live in private
-- document storage, like evidence files; the row keeps the SHA-256 the server computed over them.
-- Deleting the comment deletes its rows, and storage then drops a file no other row names.
CREATE TABLE record_comment_files (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    comment_id bigint NOT NULL,
    content_digest text NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    size_bytes bigint NOT NULL CHECK (size_bytes > 0),
    content_type text NOT NULL CHECK (length(content_type) BETWEEN 1 AND 255),
    file_name text NOT NULL CHECK (length(file_name) BETWEEN 1 AND 255),
    uploaded_by_member_id text NOT NULL CHECK (btrim(uploaded_by_member_id) <> ''),
    uploaded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 128),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, uploaded_by_member_id, request_id),
    FOREIGN KEY (workspace_id, comment_id) REFERENCES record_comments (workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX record_comment_files_comment ON record_comment_files (workspace_id, comment_id);
CREATE INDEX record_comment_files_digest ON record_comment_files (content_digest);
