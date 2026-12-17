ALTER TABLE trust_center_settings
    ADD COLUMN questionnaire_uploads_enabled boolean NOT NULL DEFAULT false;

ALTER TABLE security_questionnaires
    ADD COLUMN requester_email text;

-- Count attempts before opening a workbook, including files that fail to parse.
CREATE TABLE trust_questionnaire_limits (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) ON DELETE CASCADE,
    started_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    attempts integer NOT NULL DEFAULT 1
);
