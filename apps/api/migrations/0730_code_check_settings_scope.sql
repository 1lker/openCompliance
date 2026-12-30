-- A service account may hold the scope that reads the limits and approved exceptions of the check
-- of infrastructure code. NOT VALID: the installed rule allowed less, so every stored row fits.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'api_tokens'::regclass AND conname = 'service_account_scopes';
    IF strpos(installed, $sql$'read_records'::text$sql$) = 0 THEN
        RAISE EXCEPTION 'service_account_scopes does not list read_records';
    END IF;
    ALTER TABLE api_tokens DROP CONSTRAINT service_account_scopes;
    EXECUTE format('ALTER TABLE api_tokens ADD CONSTRAINT service_account_scopes CHECK (%s) NOT VALID',
        replace(installed, $sql$'read_records'::text$sql$,
                $sql$'read_records'::text, 'read_code_check_settings'::text$sql$));
END $$;
