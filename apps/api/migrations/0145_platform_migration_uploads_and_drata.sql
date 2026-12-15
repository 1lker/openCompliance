-- Platform migration large chunked uploads (IAN-436) and Drata snapshot support (IAN-437):
-- - widen source_platform check constraints on migration_imports and migration_source_links
--   to preserve 'ciso_assistant' and add 'drata'
-- - add migration_upload_sessions to track workspace-scoped chunked upload sessions whose
--   raw bytes are spooled on disk until preview/import completes or the session expires

ALTER TABLE migration_imports
    DROP CONSTRAINT migration_imports_source_platform_check,
    ADD CONSTRAINT migration_imports_source_platform_check
        CHECK (source_platform IN ('ciso_assistant', 'drata'));

ALTER TABLE migration_source_links
    DROP CONSTRAINT migration_source_links_source_platform_check,
    ADD CONSTRAINT migration_source_links_source_platform_check
        CHECK (source_platform IN ('ciso_assistant', 'drata'));

CREATE TABLE migration_upload_sessions (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id text NOT NULL CHECK (id ~ '^[0-9a-f]{32}$'),
    source_platform text NOT NULL CHECK (source_platform IN ('ciso_assistant', 'drata')),
    file_name text CHECK (length(file_name) BETWEEN 1 AND 255),
    total_bytes bigint NOT NULL DEFAULT 0 CHECK (total_bytes >= 0),
    chunk_count integer NOT NULL DEFAULT 0 CHECK (chunk_count >= 0),
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id)
);

CREATE INDEX migration_upload_sessions_updated_at
    ON migration_upload_sessions (updated_at);
