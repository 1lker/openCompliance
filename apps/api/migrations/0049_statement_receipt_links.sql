-- Existing statements have no captured associations. Do not reconstruct them from live links.
CREATE TABLE applicability_statement_receipt_links (
    workspace_id text NOT NULL,
    statement_id bigint NOT NULL,
    control_id bigint NOT NULL,
    link_id bigint NOT NULL,
    check_id text NOT NULL,
    evidence_revision_digest text NOT NULL,
    PRIMARY KEY (workspace_id, statement_id, control_id, link_id),
    FOREIGN KEY (workspace_id, statement_id, control_id)
        REFERENCES applicability_statement_entries (workspace_id, statement_id, control_id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, check_id, evidence_revision_digest)
        REFERENCES review_evidence_receipts (workspace_id, check_id, evidence_revision_digest)
);
