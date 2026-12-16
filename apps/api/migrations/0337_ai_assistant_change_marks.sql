-- A change an AI assistant makes is recorded as the assistant's in the route's own transaction. The
-- guard, once it has held the token's row and found it still allows changes, records the call under
-- the token as a read naming the tool, and marks the transaction with the token, the tool and that
-- record (`app.ai_assistant_token`, `app.ai_assistant_tool`, `app.ai_assistant_call`). Every
-- Activity event the transaction records names the token and the tool, and the first takes the
-- place of the call's record, which no other transaction has seen. A call that records no event of
-- its own, such as resolving a thread already resolved, stays recorded as a read. So each call is
-- recorded once, and commits with the change or not at all. An event that already names a token or
-- a tool keeps its own.
CREATE FUNCTION mark_ai_assistant_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.api_token_id := current_setting('app.ai_assistant_token')::bigint;
    NEW.ai_assistant_tool := NULLIF(current_setting('app.ai_assistant_tool', true), '');
    DELETE FROM access_events
     WHERE id = NULLIF(current_setting('app.ai_assistant_call', true), '')::bigint
       AND kind = 'ai_assistant_read' AND api_token_id = NEW.api_token_id;
    PERFORM set_config('app.ai_assistant_call', '', true);
    RETURN NEW;
END $$;

CREATE TRIGGER access_events_mark_ai_assistant_change BEFORE INSERT ON access_events
    FOR EACH ROW
    WHEN (NEW.api_token_id IS NULL AND NEW.ai_assistant_tool IS NULL
          AND current_setting('app.ai_assistant_token', true) <> '')
    EXECUTE FUNCTION mark_ai_assistant_change();

-- Any event may name the token and the tool of the assistant that made it; a token or a tool alone
-- stays where the installed checks allow it. Each installed constraint is extended without
-- restating it, so what intervening migrations allowed stays.
DO $$
DECLARE
    installed text;
    check_name text;
BEGIN
    FOREACH check_name IN ARRAY ARRAY[
        'access_events_api_token_target_check', 'access_events_ai_assistant_call_check'
    ] LOOP
        SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed
        FROM pg_constraint
        WHERE conrelid = 'access_events'::regclass AND conname = check_name;
        EXECUTE format('ALTER TABLE access_events DROP CONSTRAINT %I', check_name);
        EXECUTE format(
            'ALTER TABLE access_events ADD CONSTRAINT %I CHECK ((%s) OR (api_token_id IS NOT NULL AND ai_assistant_tool IS NOT NULL))',
            check_name, installed
        );
    END LOOP;
END $$;
