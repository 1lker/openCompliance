-- Original report files a tester attached to a finding. The bytes live in private document
-- storage; the row keeps the SHA-256 the server computed over them.
CREATE TABLE external_finding_report_files (
    workspace_id text NOT NULL,
    finding_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    content_digest text NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    size_bytes bigint NOT NULL CHECK (size_bytes > 0),
    content_type text NOT NULL CHECK (length(content_type) BETWEEN 1 AND 255),
    file_name text NOT NULL CHECK (length(file_name) BETWEEN 1 AND 255),
    uploaded_by_member_id text NOT NULL,
    uploaded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    -- A report names the file together with the digest it repeats.
    UNIQUE (workspace_id, finding_id, id, content_digest),
    UNIQUE (workspace_id, uploaded_by_member_id, request_id),
    FOREIGN KEY (workspace_id, finding_id) REFERENCES external_findings (workspace_id, id)
);

-- A report either names its stored file or keeps the custodian reference when the report stays
-- with the custodian. A stored file's digest is the one the server computed.
ALTER TABLE external_finding_reports
    ALTER COLUMN document_reference DROP NOT NULL,
    ADD COLUMN file_id bigint,
    ADD COLUMN file_digest text GENERATED ALWAYS AS (
        CASE WHEN file_id IS NOT NULL THEN substr(document_digest, 8) END
    ) STORED,
    ADD FOREIGN KEY (workspace_id, finding_id, file_id, file_digest)
        REFERENCES external_finding_report_files (workspace_id, finding_id, id, content_digest),
    ADD CONSTRAINT external_finding_reports_document_check
        CHECK ((document_reference IS NULL) = (file_id IS NOT NULL));
