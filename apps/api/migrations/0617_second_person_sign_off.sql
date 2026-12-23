-- In a team too small for an independent signer, the second person signs an access review off
-- although they decided some of its accounts or review one of its systems. The review keeps that
-- it was signed off this way, and the auditor reads it. The review's own reviewer never signs,
-- somebody other than the signer decided at least one account, and somebody other than the signer
-- looked at each account that matches no member and keeps access, because it could be the signer's
-- own. The database refuses all three.
-- That nobody independent is left is checked by the server under the review's lock, not here.
ALTER TABLE access_reviews
    ADD COLUMN signer_took_part boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT access_reviews_signer_took_part_check
        CHECK (NOT signer_took_part OR signed_off_at IS NOT NULL);

-- Whoever decided an account took part, also once somebody else decided it again.
ALTER TABLE access_review_accounts ADD COLUMN earlier_deciders text[] NOT NULL DEFAULT '{}';

CREATE FUNCTION access_review_keep_earlier_decider() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.earlier_deciders := OLD.earlier_deciders;
    IF OLD.decided_by_member_id IS NOT NULL
        AND OLD.decided_by_member_id IS DISTINCT FROM NEW.decided_by_member_id
        AND OLD.decided_by_member_id <> ALL (OLD.earlier_deciders)
    THEN
        NEW.earlier_deciders := OLD.earlier_deciders || OLD.decided_by_member_id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER access_review_earlier_decider_kept
    BEFORE UPDATE ON access_review_accounts
    FOR EACH ROW EXECUTE FUNCTION access_review_keep_earlier_decider();

CREATE OR REPLACE FUNCTION access_review_guard_review() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    -- A delete passes only inside the transaction that retires this exact company (0469).
    IF TG_OP = 'DELETE' AND EXISTS (
        SELECT 1 FROM platform_deleted_workspaces d
        WHERE d.id = OLD.workspace_id AND d.deleting_transaction = pg_current_xact_id()
    ) THEN RETURN OLD; END IF;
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
            IF EXISTS (
                SELECT 1 FROM access_review_accounts account
                WHERE (account.workspace_id, account.review_id) = (OLD.workspace_id, OLD.id)
                  AND account.decided_by_member_id = NEW.signed_off_by_member_id
                  AND account.decision IN ('keep', 'change')
                  AND COALESCE(account.change_recorded_by_member_id, account.decided_by_member_id)
                      = account.decided_by_member_id
                  AND account.member_id IS NULL AND account.linked_members = '{}'
            ) THEN
                RAISE EXCEPTION 'access review % is signed off by the only member who looked at an account without a match',
                    OLD.id USING ERRCODE = '23514';
            END IF;
        ELSIF EXISTS (
            SELECT 1 FROM access_review_accounts account
            WHERE (account.workspace_id, account.review_id) = (OLD.workspace_id, OLD.id)
              AND (account.decided_by_member_id = NEW.signed_off_by_member_id
                   OR NEW.signed_off_by_member_id = ANY (account.earlier_deciders))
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

-- What a member of the workspace could do before their role changed or their membership ended while
-- a review was open. A review signed by somebody who took part names the program managers among
-- them, because one of them could have signed it independently. The server reads who managed the
-- program from the stored role, presets and custom role grants.
CREATE TABLE access_review_former_roles (
    workspace_id text NOT NULL,
    review_id bigint NOT NULL,
    member_id text NOT NULL,
    role workspace_role NOT NULL,
    presets member_preset[] NOT NULL,
    grants jsonb,
    ended_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, review_id, member_id, ended_at),
    FOREIGN KEY (workspace_id, review_id) REFERENCES access_reviews (workspace_id, id)
);

CREATE TRIGGER access_review_former_roles_append_only
    BEFORE UPDATE OR DELETE ON access_review_former_roles
    FOR EACH ROW EXECUTE FUNCTION soc2_documents_append_only();

CREATE FUNCTION access_review_keep_former_role() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM platform_deleted_workspaces d
        WHERE d.id = OLD.workspace_id AND d.deleting_transaction = pg_current_xact_id()
    ) THEN RETURN NULL; END IF;
    INSERT INTO access_review_former_roles (workspace_id, review_id, member_id, role, presets, grants)
    SELECT OLD.workspace_id, review.id, OLD.member_id, OLD.role, OLD.presets,
           custom_role_grants(OLD.workspace_id, OLD.custom_role_id)
    FROM access_reviews review
    WHERE review.workspace_id = OLD.workspace_id AND review.signed_off_at IS NULL
    ON CONFLICT DO NOTHING;
    RETURN NULL;
END;
$$;

CREATE TRIGGER workspace_members_keep_changed_role AFTER UPDATE ON workspace_members
    FOR EACH ROW WHEN (OLD.role = 'operator' AND (OLD.role, OLD.presets, OLD.custom_role_id)
        IS DISTINCT FROM (NEW.role, NEW.presets, NEW.custom_role_id))
    EXECUTE FUNCTION access_review_keep_former_role();
CREATE TRIGGER workspace_members_keep_ended_role AFTER DELETE ON workspace_members
    FOR EACH ROW WHEN (OLD.role = 'operator')
    EXECUTE FUNCTION access_review_keep_former_role();

-- A sign-off by somebody who took part is an activity event of its own.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L)',
        installed, 'access_review_signed_off_by_participant'
    );
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_access_review_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_access_review_target_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_access_review_target_check CHECK (
             CASE WHEN kind = %L THEN access_review_id IS NOT NULL ELSE (%s) END)',
        'access_review_signed_off_by_participant', installed
    );
END $$;
