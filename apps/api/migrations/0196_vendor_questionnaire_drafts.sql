-- In-progress vendor review questionnaire drafts, stored per workspace, vendor, and member so
-- answers survive leaving the page, continuing to review, pressing Back, reloading, and signing
-- out and back in without leaking across members.
CREATE TABLE vendor_review_questionnaire_drafts (
    workspace_id text NOT NULL,
    vendor_id bigint NOT NULL,
    member_id text NOT NULL,
    answers jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(answers) = 'object'),
    excluded_rule_ids jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(excluded_rule_ids) = 'array'),
    questionnaire_document_id bigint,
    questionnaire_version integer,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, vendor_id, member_id),
    FOREIGN KEY (workspace_id, vendor_id) REFERENCES vendors (workspace_id, id),
    FOREIGN KEY (workspace_id, questionnaire_document_id, questionnaire_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version),
    CHECK ((questionnaire_document_id IS NULL) = (questionnaire_version IS NULL))
);
