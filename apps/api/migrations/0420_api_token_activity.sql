-- Keep every installed event and its attribution rules, including MCP calls.
DO $$
DECLARE
    installed text;
    token_kinds text := format(
        'kind IN (%L, %L, %L, %L)',
        'api_token_records_read', 'api_token_evidence_requested',
        'api_token_connector_requested', 'api_token_handoff_requested'
    );
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
                    CHECK ((%s) OR %s)', installed, token_kinds);

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_api_token_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_api_token_target_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_api_token_target_check
                    CHECK (CASE WHEN %s
                           THEN api_token_id IS NOT NULL AND ai_assistant_tool IS NULL
                           ELSE (%s) END)', token_kinds, installed);
END $$;
