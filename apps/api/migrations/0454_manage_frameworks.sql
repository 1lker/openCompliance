-- Extend the installed service account allow-list, including scopes added in parallel.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid='api_tokens'::regclass AND conname='service_account_scopes';
    ALTER TABLE api_tokens DROP CONSTRAINT service_account_scopes;
    EXECUTE format('ALTER TABLE api_tokens ADD CONSTRAINT service_account_scopes CHECK (%s)',
        replace(installed, '''rotate_token''::text', '''rotate_token''::text, ''manage_frameworks''::text'));
END $$;
