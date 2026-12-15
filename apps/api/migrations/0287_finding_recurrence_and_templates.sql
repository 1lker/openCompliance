ALTER TABLE external_findings
    ADD COLUMN regression_of text,
    ADD CHECK (regression_of <> id),
    ADD FOREIGN KEY (workspace_id, regression_of) REFERENCES external_findings (workspace_id, id);

CREATE INDEX external_findings_regressions ON external_findings (workspace_id, regression_of)
    WHERE regression_of IS NOT NULL;

CREATE TABLE finding_message_templates (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    created_by_member_id text NOT NULL,
    request_id text NOT NULL,
    title text NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 160),
    message text NOT NULL CHECK (length(btrim(message)) BETWEEN 1 AND 1000),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, created_by_member_id, request_id),
    UNIQUE (workspace_id, title)
);
