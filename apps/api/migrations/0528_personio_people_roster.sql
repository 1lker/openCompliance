-- Personio joins the HR systems whose people roster the leaver and account-linking tests read.
-- The list is extended from the constraint as it stands, so this migration does not depend on
-- which other HR connector migrations ran before it.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check FROM pg_constraint
        WHERE conrelid = 'hr_rosters'::regclass AND conname = 'hr_rosters_provider_check';
    ALTER TABLE hr_rosters DROP CONSTRAINT hr_rosters_provider_check;
    EXECUTE format('ALTER TABLE hr_rosters ADD CONSTRAINT hr_rosters_provider_check CHECK ((%s) OR provider = %L)',
        previous_check, 'personio');
END $$;
