ALTER TABLE audit_engagement_feedback
    ADD COLUMN source_reference text CHECK (source_reference IS NULL OR length(source_reference) BETWEEN 1 AND 512),
    ADD COLUMN attachment_document_id bigint,
    ADD COLUMN attachment_document_version integer,
    ADD FOREIGN KEY (workspace_id, attachment_document_id, attachment_document_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version),
    ADD CHECK ((attachment_document_id IS NULL) = (attachment_document_version IS NULL)),
    ADD CHECK (kind = 'response' OR (source_reference IS NULL AND attachment_document_id IS NULL));
