ALTER TABLE github_change_captures
    ALTER COLUMN record DROP NOT NULL,
    ADD COLUMN artifact_digest text,
    ADD CONSTRAINT github_capture_storage_xor CHECK (
        (record IS NOT NULL) <> (artifact_digest IS NOT NULL)
    ),
    ADD CONSTRAINT github_capture_artifact_digest CHECK (
        artifact_digest IS NULL OR artifact_digest ~ '^[0-9a-f]{64}$'
    );

CREATE INDEX github_capture_artifact_references
    ON github_change_captures (artifact_digest) WHERE artifact_digest IS NOT NULL;
