-- What was decided on an account before somebody decided it again: the decision, its reason, who decided it and when,
-- oldest first. Until now a new decision replaced the old one, and only its decider was kept (0620).
ALTER TABLE access_review_accounts ADD COLUMN earlier_decisions jsonb NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(earlier_decisions) = 'array');

CREATE OR REPLACE FUNCTION access_review_keep_earlier_decider() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.earlier_deciders := OLD.earlier_deciders;
    NEW.earlier_decisions := OLD.earlier_decisions;
    IF OLD.decided_by_member_id IS NOT NULL
        AND OLD.decided_by_member_id IS DISTINCT FROM NEW.decided_by_member_id
        AND OLD.decided_by_member_id <> ALL (OLD.earlier_deciders)
    THEN
        NEW.earlier_deciders := OLD.earlier_deciders || OLD.decided_by_member_id;
    END IF;
    IF OLD.decision IS NOT NULL
        AND (OLD.decision, OLD.reason, OLD.decided_by_member_id)
            IS DISTINCT FROM (NEW.decision, NEW.reason, NEW.decided_by_member_id)
    THEN
        NEW.earlier_decisions := OLD.earlier_decisions || jsonb_build_object(
            'decision', OLD.decision,
            'reason', OLD.reason,
            'decided_by_member_id', OLD.decided_by_member_id,
            'decided_at', OLD.decided_at);
    END IF;
    RETURN NEW;
END;
$$;
