-- Include agreements and workspace sealing keys in the workspace deletion graph.
ALTER TABLE signing_requests ADD FOREIGN KEY (workspace_id) REFERENCES workspaces(id);
ALTER TABLE document_seal_keys ADD FOREIGN KEY (workspace_id) REFERENCES workspaces(id);

-- Workspace deletion considers every stored digest, including tombstones. Before
-- removing a candidate the store checks live references in every workspace.
CREATE VIEW evidence_object_references (workspace_id, digest, live) AS
    SELECT workspace_id, artifact_digest, tombstoned_at IS NULL FROM github_change_captures
        WHERE artifact_digest IS NOT NULL
    UNION ALL SELECT workspace_id, content_digest, tombstoned_at IS NULL FROM evidence_document_versions
        WHERE content_digest IS NOT NULL
    UNION ALL SELECT workspace_id, content_digest, true FROM external_finding_report_files
    UNION ALL SELECT workspace_id, content_digest, true FROM training_material_files
    UNION ALL SELECT workspace_id, content_digest, true FROM record_comment_files
    UNION ALL SELECT workspace_id, source_sha256, tombstoned_at IS NULL FROM prowler_scan_imports
    UNION ALL SELECT workspace_id, redacted_content_digest, tombstoned_at IS NULL FROM evidence_redactions
        WHERE redacted_content_digest IS NOT NULL
    UNION ALL SELECT workspace_id, source_hash, true FROM signing_requests
    UNION ALL SELECT workspace_id, file_hash, true FROM signing_outcomes WHERE file_hash IS NOT NULL;

CREATE VIEW live_evidence_objects AS
    SELECT digest FROM evidence_object_references WHERE live;

CREATE INDEX signing_source_reference ON signing_requests (source_hash);
CREATE INDEX signing_file_reference ON signing_outcomes (file_hash) WHERE file_hash IS NOT NULL;
CREATE INDEX signing_requester ON signing_requests (workspace_id, requester, id);
CREATE INDEX signing_policy ON signing_requests (workspace_id, policy_id, id);

-- No signature verification or certificate uses these personal details.
ALTER TABLE signing_confirmations DROP COLUMN source_ip, DROP COLUMN user_agent;
