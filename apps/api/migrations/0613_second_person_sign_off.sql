-- In a team too small for an independent signer, the second person signs an access review off
-- although they decided some of its accounts or review one of its systems. The review keeps that
-- it was signed off this way, and the auditor reads it. The review's own reviewer never signs,
-- and somebody other than the signer decided at least one account.
ALTER TABLE access_reviews
    ADD COLUMN signer_took_part boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT access_reviews_signer_took_part_check
        CHECK (NOT signer_took_part OR signed_off_at IS NOT NULL);

CREATE OR REPLACE FUNCTION access_review_guard_review() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.signed_off_at IS NOT NULL THEN
        RAISE EXCEPTION 'access review % is signed off', OLD.id USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.signed_off_at IS NOT NULL THEN
        IF EXISTS (
            SELECT 1 FROM access_review_accounts account
            WHERE (account.workspace_id, account.review_id) = (OLD.workspace_id, OLD.id)
              AND (account.decision IS NULL
                   OR (account.decision = 'revoke' AND account.removed_on IS NULL))
        ) THEN
            RAISE EXCEPTION 'access review % is not complete', OLD.id USING ERRCODE = '55000';
        END IF;
        IF NEW.signer_took_part THEN
            IF NOT EXISTS (
                SELECT 1 FROM access_review_accounts account
                WHERE (account.workspace_id, account.review_id) = (OLD.workspace_id, OLD.id)
                  AND account.decided_by_member_id <> NEW.signed_off_by_member_id
            ) THEN
                RAISE EXCEPTION 'access review % is signed off by the only member who decided it',
                    OLD.id USING ERRCODE = '23514';
            END IF;
        ELSIF EXISTS (
            SELECT 1 FROM access_review_accounts account
            WHERE (account.workspace_id, account.review_id) = (OLD.workspace_id, OLD.id)
              AND account.decided_by_member_id = NEW.signed_off_by_member_id
        ) THEN
            RAISE EXCEPTION 'access review % is signed off by a member who decided one of its accounts',
                OLD.id USING ERRCODE = '23514';
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION access_review_guard_signer() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.signed_off_at IS NOT NULL AND NOT NEW.signer_took_part AND EXISTS (
        SELECT 1 FROM access_review_accounts
         WHERE workspace_id = OLD.workspace_id AND review_id = OLD.id
           AND reviewer_member_id = NEW.signed_off_by_member_id
    ) THEN
        RAISE EXCEPTION 'access review % is signed off by one of its reviewers', OLD.id USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
