-- Keep answers (including the reason for non-applicability) only in the
-- retention-managed private version. Its control_document_pins are the links.
CREATE TABLE evidence_forms (
    workspace_id text NOT NULL,
    document_id bigint NOT NULL,
    document_version integer NOT NULL DEFAULT 1 CHECK (document_version = 1),
    form_kind text NOT NULL CHECK (form_kind IN (
        'board_minutes', 'incident_tabletop', 'access_request', 'access_review'
    )),
    not_applicable boolean NOT NULL,
    PRIMARY KEY (workspace_id, document_id),
    FOREIGN KEY (workspace_id, document_id, document_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version)
);
