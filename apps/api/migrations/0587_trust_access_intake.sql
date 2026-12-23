-- Every access request a visitor sends counts toward the workspace's hour, also one that adds to a
-- request that already waits. Extend the installed counter without resetting other visitor forms.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
      FROM pg_constraint
     WHERE conrelid = 'trust_center_intake_limits'::regclass
       AND conname = 'trust_center_intake_limits_kind_check';
    EXECUTE format(
        'ALTER TABLE trust_center_intake_limits
           DROP CONSTRAINT trust_center_intake_limits_kind_check,
           ADD CONSTRAINT trust_center_intake_limits_kind_check CHECK ((%s) OR kind = ''access_request'')',
        previous_check);
END $$;
