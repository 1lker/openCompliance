-- AI assistants that change the workspace: a member may let a connection call the MCP server's
-- tools that change the workspace, not only read it. A pasted token holds the grant as the
-- `ai_assistant_write` scope beside `ai_assistant` when its member allowed changes at creation; a
-- sign-in holds it when the client asked for the `write` scope and the member allowed it.

-- Only an AI assistant token holds the grant, and only beside its read scope.
ALTER TABLE api_tokens ADD CONSTRAINT api_tokens_ai_assistant_write_check CHECK (
    NOT ('ai_assistant_write' = ANY (scopes))
    OR scopes = ARRAY['ai_assistant', 'ai_assistant_write']::text[]
);

-- The grant travels with the one-time code the member's approval issues.
ALTER TABLE oauth_authorization_codes ADD COLUMN allows_changes boolean NOT NULL DEFAULT false;

-- Activity records each call of a tool that changes the workspace, as it records each read: under
-- the token, naming the tool, once the route answered, and a change the route refused apart from
-- one it made. Each installed constraint is extended without restating it, so the event kinds
-- added by intervening migrations stay.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L))',
        previous_check, 'ai_assistant_write', 'ai_assistant_write_refused'
    );
END;
$$;

DO $$
DECLARE
    existing text;
    tool_check name;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT existing
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass
      AND conname = 'access_events_api_token_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_api_token_target_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_api_token_target_check
        CHECK (CASE WHEN kind IN (''ai_assistant_write'', ''ai_assistant_write_refused'')
                    THEN api_token_id IS NOT NULL
                    ELSE (%s) END)', existing);

    -- 0242 left the check that a read names its tool unnamed.
    SELECT conname INTO STRICT tool_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%ai_assistant_tool IS NOT NULL%';
    EXECUTE format('ALTER TABLE access_events DROP CONSTRAINT %I', tool_check);
END $$;

ALTER TABLE access_events ADD CONSTRAINT access_events_ai_assistant_call_check
    CHECK ((kind IN ('ai_assistant_read', 'ai_assistant_write', 'ai_assistant_write_refused'))
        = (ai_assistant_tool IS NOT NULL));
