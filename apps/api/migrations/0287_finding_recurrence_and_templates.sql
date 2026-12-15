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
    id text NOT NULL DEFAULT gen_random_uuid()::text,
    revision integer NOT NULL DEFAULT 1,
    title text CHECK (length(btrim(title)) BETWEEN 1 AND 160),
    message text CHECK (length(btrim(message)) BETWEEN 1 AND 1000),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    -- A deletion clears the text but keeps the request key so a delayed retry cannot recreate it.
    CHECK ((title IS NULL) = (message IS NULL)),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    UNIQUE (workspace_id, title)
);

-- Extend the installed constraint without dropping event kinds added by intervening migrations.
DO $$
DECLARE
    existing text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT existing
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
        CHECK ((%s) OR kind IN (''finding_template_created'', ''finding_template_updated'', ''finding_template_deleted''))', existing);
END $$;
