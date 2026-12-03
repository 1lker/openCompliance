CREATE TABLE control_evidence_links (
    workspace_id text NOT NULL,
    control_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    control_revision integer NOT NULL CHECK (control_revision > 0),
    check_id text NOT NULL,
    evidence_revision_digest text NOT NULL,
    check_title text NOT NULL,
    result check_status NOT NULL,
    checked_at timestamptz NOT NULL CHECK (isfinite(checked_at)),
    linked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    linked_by_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, control_id, id),
    UNIQUE (workspace_id, control_id, control_revision, check_id, evidence_revision_digest),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id),
    FOREIGN KEY (workspace_id, check_id, evidence_revision_digest)
        REFERENCES review_evidence_receipts (workspace_id, check_id, evidence_revision_digest)
);
