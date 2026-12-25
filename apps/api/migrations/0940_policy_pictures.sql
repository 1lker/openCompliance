-- The pictures of policy texts. A text names each by the SHA-256 of its bytes, so the digest of a
-- revision, its approval and its signatures cover its pictures, and a stored picture never changes.
CREATE TABLE policy_pictures (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    media_type text NOT NULL CHECK (media_type IN ('image/png', 'image/jpeg')),
    -- The same bound as `PICTURE_BYTES_MAX` in `policies/pictures.rs`.
    bytes bytea NOT NULL CHECK (octet_length(bytes) BETWEEN 1 AND 524288),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, digest)
);
