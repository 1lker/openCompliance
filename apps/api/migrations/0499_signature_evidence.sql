-- The store is content-addressed across all workspaces. Keep this inventory common to
-- unlinking, startup and recovery. UNION ALL lets a digest lookup use the source indexes.
CREATE VIEW live_evidence_objects (digest) AS
    SELECT artifact_digest FROM github_change_captures
        WHERE artifact_digest IS NOT NULL AND tombstoned_at IS NULL
    UNION ALL SELECT content_digest FROM evidence_document_versions WHERE tombstoned_at IS NULL
    UNION ALL SELECT content_digest FROM external_finding_report_files
    UNION ALL SELECT content_digest FROM training_material_files
    UNION ALL SELECT content_digest FROM record_comment_files
    UNION ALL SELECT source_sha256 FROM prowler_scan_imports WHERE tombstoned_at IS NULL
    UNION ALL SELECT redacted_content_digest FROM evidence_redactions
        WHERE redacted_content_digest IS NOT NULL AND tombstoned_at IS NULL
    UNION ALL SELECT source_hash FROM signing_requests
    UNION ALL SELECT file_hash FROM signing_outcomes WHERE file_hash IS NOT NULL;

CREATE INDEX signing_source_reference ON signing_requests (source_hash);
CREATE INDEX signing_file_reference ON signing_outcomes (file_hash) WHERE file_hash IS NOT NULL;
CREATE INDEX signing_requester ON signing_requests (workspace_id, requester, id);
CREATE INDEX signing_policy ON signing_requests (workspace_id, policy_id, id);

-- No signature verification or certificate uses these personal details.
ALTER TABLE signing_confirmations DROP COLUMN source_ip, DROP COLUMN user_agent;
