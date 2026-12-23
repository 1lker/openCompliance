-- The restricted document that holds a signed-off review. The controls it is evidence for are the
-- document's pins (control_document_pins), as for every other document. A review gets another
-- document once retention emptied the first one.
CREATE TABLE access_review_evidence (
    workspace_id text NOT NULL,
    review_id bigint NOT NULL,
    document_id bigint NOT NULL,
    document_version integer NOT NULL DEFAULT 1 CHECK (document_version = 1),
    PRIMARY KEY (workspace_id, review_id, document_id),
    FOREIGN KEY (workspace_id, review_id) REFERENCES access_reviews (workspace_id, id),
    FOREIGN KEY (workspace_id, document_id, document_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version)
);

CREATE INDEX access_review_evidence_document
    ON access_review_evidence (workspace_id, document_id);
