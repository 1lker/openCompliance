ALTER TABLE trust_center_settings
    ADD COLUMN questionnaire_uploads_enabled boolean NOT NULL DEFAULT false;

ALTER TABLE security_questionnaires
    ADD COLUMN requester_email text CHECK (requester_email IS NULL OR
        (created_by_member_id = 'system:trust-center' AND length(requester_email) BETWEEN 3 AND 254
         AND requester_email !~ '[[:space:][:cntrl:]]'));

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

CREATE OR REPLACE FUNCTION security_questionnaire_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    -- Only a one-way contact erasure may change a completed visitor record.
    IF TG_OP = 'UPDATE' AND OLD.completed_at IS NOT NULL
       AND OLD.created_by_member_id = 'system:trust-center'
       AND OLD.requester_email IS NOT NULL AND NEW.requester_email IS NULL
       AND NEW.requester = '—'
       AND to_jsonb(NEW) - 'requester' - 'requester_email'
           = to_jsonb(OLD) - 'requester' - 'requester_email' THEN
        RETURN NEW;
    END IF;
    IF OLD.completed_at IS NOT NULL THEN
        RAISE EXCEPTION 'security questionnaire % is completed', OLD.id USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.completed_at IS NOT NULL AND EXISTS (
        SELECT 1 FROM security_questionnaire_questions question
        WHERE (question.workspace_id, question.questionnaire_id) = (OLD.workspace_id, OLD.id)
          AND question.state <> 'approved'
    ) THEN
        RAISE EXCEPTION 'security questionnaire % has unapproved answers', OLD.id
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION security_questionnaire_question_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        -- Decline locks the parent first, just like answer and completion.
        PERFORM 1 FROM security_questionnaires
         WHERE workspace_id = OLD.workspace_id AND id = OLD.questionnaire_id
           AND created_by_member_id = 'system:trust-center' AND completed_at IS NULL
         FOR UPDATE;
        IF FOUND THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'security questionnaire questions are not deleted' USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF (NEW.workspace_id, NEW.questionnaire_id, NEW.position, NEW.section, NEW.question)
           IS DISTINCT FROM (OLD.workspace_id, OLD.questionnaire_id, OLD.position, OLD.section, OLD.question) THEN
            RAISE EXCEPTION 'a security questionnaire question keeps its text and place'
                USING ERRCODE = '55000';
        END IF;
        IF EXISTS (
            SELECT 1 FROM security_questionnaires questionnaire
            WHERE (questionnaire.workspace_id, questionnaire.id) = (OLD.workspace_id, OLD.questionnaire_id)
              AND questionnaire.completed_at IS NOT NULL
        ) THEN
            RAISE EXCEPTION 'security questionnaire % is completed', OLD.questionnaire_id
                USING ERRCODE = '55000';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
