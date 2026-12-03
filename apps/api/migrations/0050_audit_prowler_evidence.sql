CREATE TABLE audit_engagement_prowler_evidence (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    control_id bigint NOT NULL,
    prowler_evidence_id bigint NOT NULL,
    control_revision integer NOT NULL CHECK (control_revision > 0),
    evidence jsonb NOT NULL CHECK (
        jsonb_typeof(evidence) = 'object' AND octet_length(evidence::text) <= 8192
        AND evidence @> jsonb_build_object('id', prowler_evidence_id::text, 'controlRevision', control_revision)
    ),
    PRIMARY KEY (workspace_id, engagement_id, control_id, prowler_evidence_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id, prowler_evidence_id)
        REFERENCES control_prowler_evidence (workspace_id, control_id, id)
);
