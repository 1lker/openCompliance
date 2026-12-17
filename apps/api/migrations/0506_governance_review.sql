-- Existing snapshots predate the classification and review fields. Keep those facts unknown.
ALTER TABLE governance_revisions
    ADD COLUMN details jsonb CHECK (jsonb_typeof(details) = 'object'),
    ADD COLUMN related jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(related) = 'object');

CREATE TABLE audit_engagement_governance (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    record_id bigint NOT NULL,
    revision integer NOT NULL,
    PRIMARY KEY (workspace_id, engagement_id, record_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, record_id, revision)
        REFERENCES governance_revisions (workspace_id, record_id, revision)
);
CREATE INDEX governance_shares ON audit_engagement_governance (workspace_id, record_id, revision);
