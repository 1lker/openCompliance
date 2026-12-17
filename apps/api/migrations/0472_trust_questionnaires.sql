ALTER TABLE trust_center_settings
    ADD COLUMN questionnaire_uploads_enabled boolean NOT NULL DEFAULT false;

ALTER TABLE security_questionnaires
    ADD COLUMN requester_email text;

-- Extend the installed public intake counter without resetting other visitor forms.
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
           ADD CONSTRAINT trust_center_intake_limits_kind_check CHECK ((%s) OR kind = ''questionnaire'')',
        previous_check);
END $$;
