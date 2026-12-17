ALTER TABLE workspaces ADD COLUMN frame_origins text[] NOT NULL DEFAULT '{}';
ALTER TABLE sessions ADD COLUMN embedded_origin text;
CREATE TABLE embed_links (
    challenge text PRIMARY KEY CHECK (challenge ~ '^[0-9a-f]{64}$'),
    digest bytea UNIQUE CHECK (octet_length(digest)=32),
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    token_id bigint NOT NULL,
    origin text NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '60 seconds',
    FOREIGN KEY (workspace_id, member_id) REFERENCES workspace_members(workspace_id, member_id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, token_id) REFERENCES api_tokens(workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX embed_link_expiry ON embed_links(expires_at);

-- Extend the installed constraints without dropping other token scopes or event kinds.
DO $$
DECLARE
    installed text;
    kinds text := format('kind IN (%L,%L,%L)', 'embed_link_issued','embed_link_refused','embed_link_redeemed');
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
      WHERE conrelid='api_tokens'::regclass AND conname='service_account_scopes';
    ALTER TABLE api_tokens DROP CONSTRAINT service_account_scopes;
    EXECUTE format('ALTER TABLE api_tokens ADD CONSTRAINT service_account_scopes CHECK (%s)',
        replace(installed, '''rotate_token''::text', '''rotate_token''::text, ''embed_sign_in''::text'));

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
      WHERE conrelid='access_events'::regclass AND conname='access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR %s)', installed, kinds);

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
      WHERE conrelid='access_events'::regclass AND conname='access_events_api_token_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_api_token_target_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_api_token_target_check
        CHECK (CASE WHEN %s THEN api_token_id IS NOT NULL AND ai_assistant_tool IS NULL
                    ELSE (%s) END)', kinds, installed);
END $$;
