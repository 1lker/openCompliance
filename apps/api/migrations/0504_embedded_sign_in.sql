ALTER TABLE workspaces ADD COLUMN frame_origins text[] NOT NULL DEFAULT '{}';
-- Only the validated public parent origin is retained, never a credential or a URL path.
ALTER TABLE access_events
    ADD COLUMN embedded_origin text,
    ADD CONSTRAINT access_events_embedded_origin_check CHECK (
        CASE WHEN kind IN ('embed_link_issued','embed_link_redeemed')
                  OR (kind='signed_in' AND api_token_id IS NOT NULL)
             THEN actor_member_id IS NOT NULL AND embedded_origin IS NOT NULL
                  AND embedded_origin LIKE 'https://%'
             WHEN kind='embed_link_refused' THEN embedded_origin IS NULL
                  OR (actor_member_id IS NOT NULL AND embedded_origin LIKE 'https://%')
             ELSE embedded_origin IS NULL END
    );
ALTER TABLE sessions
    ADD COLUMN embedded_origin text,
    ADD COLUMN embedded_token_id bigint,
    ADD COLUMN embedded_grantor text,
    ADD CHECK (num_nonnulls(embedded_origin, embedded_token_id, embedded_grantor) IN (0, 3)),
    ADD FOREIGN KEY (workspace_id, embedded_token_id) REFERENCES api_tokens(workspace_id, id) ON DELETE CASCADE,
    ADD FOREIGN KEY (workspace_id, embedded_grantor) REFERENCES workspace_members(workspace_id, member_id) ON DELETE CASCADE;
CREATE INDEX sessions_embed_token ON sessions(workspace_id, embedded_token_id) WHERE embedded_token_id IS NOT NULL;
CREATE INDEX sessions_embed_grantor ON sessions(workspace_id, embedded_grantor) WHERE embedded_grantor IS NOT NULL;

-- End delegated sessions in the transaction removing the authority. A later promotion
-- must never bring a previously invalidated session back to life.
CREATE FUNCTION expire_embedded_sessions() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME = 'api_tokens' THEN
        DELETE FROM sessions WHERE workspace_id=OLD.workspace_id AND embedded_token_id=OLD.id;
    ELSE
        DELETE FROM sessions WHERE workspace_id=OLD.workspace_id AND embedded_grantor=OLD.member_id;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER expire_embed_token AFTER UPDATE OF revoked_at, scopes ON api_tokens
    FOR EACH ROW WHEN (NEW.revoked_at IS NOT NULL OR NOT ('embed_sign_in'=ANY(NEW.scopes)))
    EXECUTE FUNCTION expire_embedded_sessions();
CREATE TRIGGER expire_embed_grantor AFTER UPDATE ON workspace_members
    FOR EACH ROW WHEN ((OLD.role, OLD.presets, OLD.custom_role_id)
        IS DISTINCT FROM (NEW.role, NEW.presets, NEW.custom_role_id))
    EXECUTE FUNCTION expire_embedded_sessions();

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

-- A quick resume must not restore authorization issued before the suspension.
CREATE FUNCTION discard_suspended_embed_links() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM embed_links WHERE workspace_id=NEW.workspace_id;
    RETURN NEW;
END $$;
CREATE TRIGGER discard_suspended_embed_links AFTER UPDATE OF suspended_at ON workspace_lifecycle
    FOR EACH ROW WHEN (NEW.suspended_at IS NOT NULL)
    EXECUTE FUNCTION discard_suspended_embed_links();

-- Extend the installed constraints without dropping other token scopes or event kinds.
DO $$
DECLARE
    installed text;
    previous_check text;
    kinds text := format('kind IN (%L,%L,%L)', 'embed_link_issued','embed_link_refused','embed_link_redeemed');
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
      WHERE conrelid='api_tokens'::regclass AND conname='service_account_scopes';
    ALTER TABLE api_tokens DROP CONSTRAINT service_account_scopes;
    EXECUTE format('ALTER TABLE api_tokens ADD CONSTRAINT service_account_scopes CHECK (%s)',
        replace(installed, '''rotate_token''::text', '''rotate_token''::text, ''embed_sign_in''::text'));

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check FROM pg_constraint
      WHERE conrelid='access_events'::regclass AND conname='access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
        CHECK ((%s) OR kind IN (%L,%L,%L,%L))', previous_check,
        'embed_link_issued', 'embed_link_refused', 'embed_link_redeemed', 'frame_origins_changed');

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
      WHERE conrelid='access_events'::regclass AND conname='access_events_api_token_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_api_token_target_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_api_token_target_check
        CHECK (CASE WHEN (%s) OR (kind = ''signed_in'' AND api_token_id IS NOT NULL)
                    THEN api_token_id IS NOT NULL AND ai_assistant_tool IS NULL
                    ELSE (%s) END)', kinds, installed);
END $$;
