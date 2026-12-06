-- Evidence upload through an API token: a token with the upload scope names the controls and the
-- evidence requests it may upload files to, and no other. A file it uploads is stored as any
-- uploaded document is, under the token's creator, and its version names the token, so every
-- screen that shows the file can say it came through the API.
CREATE TABLE api_token_controls (
    workspace_id text NOT NULL,
    token_id bigint NOT NULL,
    control_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, token_id, control_id),
    FOREIGN KEY (workspace_id, token_id) REFERENCES api_tokens (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id)
);

CREATE TABLE api_token_evidence_requests (
    workspace_id text NOT NULL,
    token_id bigint NOT NULL,
    control_id bigint NOT NULL,
    evidence_request_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, token_id, evidence_request_id),
    FOREIGN KEY (workspace_id, token_id) REFERENCES api_tokens (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id, evidence_request_id)
        REFERENCES control_evidence_requests (workspace_id, control_id, id)
);

-- The token a document version was uploaded through; null for a member's own upload.
ALTER TABLE evidence_document_versions
    ADD COLUMN api_token_id bigint,
    ADD FOREIGN KEY (workspace_id, api_token_id) REFERENCES api_tokens (workspace_id, id);

-- A token's upload is recorded under its creator with the events a member's upload records, and
-- those events name the token. Every other token event still names one, and no other event does.
ALTER TABLE access_events DROP CONSTRAINT access_events_api_token_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_api_token_target_check CHECK (
    CASE
        WHEN kind IN ('api_token_created', 'api_token_revoked', 'api_token_refused',
                      'api_token_status_read', 'api_token_result_pushed')
            THEN api_token_id IS NOT NULL
        WHEN kind IN ('document_uploaded', 'control_evidence_attached',
                      'control_evidence_submitted')
            THEN true
        ELSE api_token_id IS NULL
    END
);
