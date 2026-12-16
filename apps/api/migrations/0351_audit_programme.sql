CREATE TABLE audit_programme (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id text NOT NULL,
    revision integer NOT NULL DEFAULT 1 CHECK (revision > 0),
    framework text NOT NULL CHECK (length(framework) BETWEEN 1 AND 256),
    scope text NOT NULL CHECK (length(scope) BETWEEN 1 AND 500),
    audit_type text NOT NULL CHECK (length(audit_type) BETWEEN 1 AND 100),
    target_start date NOT NULL,
    target_end date NOT NULL,
    engagement_id text,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    CHECK (target_start >= DATE '0001-01-01' AND target_start <= target_end AND target_end <= DATE '9999-12-31')
);
