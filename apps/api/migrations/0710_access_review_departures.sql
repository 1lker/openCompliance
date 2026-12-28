-- What was known about the person of an account when somebody decided it: that they had left, that the
-- last day the HR system names had passed, or that it was still ahead. Until now a signed-off review
-- did not say that a leaver's access was kept knowingly. Reviews decided before this have none.
--
-- `departure_hr_only` marks what only the HR system said, which only administrators may read, and
-- `departure_hr_active` that it still called a recorded leaver active, which only they may read too. A
-- decision of somebody who could not see the mark stores none.
ALTER TABLE access_review_accounts
    ADD COLUMN departure_state text
        CHECK (departure_state IN ('left', 'last_day_passed', 'leaving')),
    ADD COLUMN departure_last_day date,
    ADD COLUMN departure_hr_only boolean,
    ADD COLUMN departure_hr_active boolean,
    ADD CONSTRAINT access_review_accounts_departure_check CHECK (
        num_nulls(departure_state, departure_hr_only, departure_hr_active) IN (0, 3)
        AND (departure_state IS NOT NULL OR departure_last_day IS NULL)
        AND (departure_state IS NULL OR decision IS NOT NULL)
    );

-- A decision that a later one replaces takes its mark along (0644).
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
            'decided_at', OLD.decided_at,
            'departure', CASE WHEN OLD.departure_state IS NOT NULL THEN jsonb_build_object(
                'state', OLD.departure_state,
                'lastDay', OLD.departure_last_day,
                'hrOnly', OLD.departure_hr_only,
                'hrActive', OLD.departure_hr_active) END);
    END IF;
    RETURN NEW;
END;
$$;
