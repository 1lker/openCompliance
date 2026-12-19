-- Service accounts in the workspace members access review (#1384).
--
-- A service account answers to one member: the member who created it, until an administrator
-- hands it to another member of the workspace.
ALTER TABLE service_accounts
    ADD COLUMN responsible_member_id text
        CHECK (responsible_member_id IS NULL OR btrim(responsible_member_id) <> '');

-- A workspace members review freezes every working service account next to the members: who
-- created it and who answered for it then, whether that member still belonged to the workspace,
-- its scopes and object grants, when it was first issued and last rotated, and its last use
-- (last_activity). Its creator and its responsible member are its linked members, so neither
-- decides on it.
ALTER TABLE access_review_accounts
    ADD COLUMN service_account_id bigint,
    ADD COLUMN service_created_by_member_id text,
    ADD COLUMN service_responsible_member_id text,
    ADD COLUMN service_responsible_active boolean,
    ADD COLUMN service_created_at timestamptz,
    ADD COLUMN service_rotated_at timestamptz,
    ADD COLUMN service_scopes text[],
    ADD COLUMN service_grants jsonb CHECK (service_grants IS NULL OR jsonb_typeof(service_grants) = 'array'),
    ADD FOREIGN KEY (workspace_id, service_account_id) REFERENCES service_accounts (workspace_id, id),
    ADD CHECK ((service_account_id IS NULL) = (service_created_by_member_id IS NULL)),
    ADD CHECK ((service_account_id IS NULL) = (service_responsible_member_id IS NULL)),
    ADD CHECK ((service_account_id IS NULL) = (service_responsible_active IS NULL)),
    ADD CHECK ((service_account_id IS NULL) = (service_created_at IS NULL)),
    ADD CHECK ((service_account_id IS NULL) = (service_scopes IS NULL)),
    ADD CHECK ((service_account_id IS NULL) = (service_grants IS NULL)),
    ADD CHECK (service_rotated_at IS NULL OR service_account_id IS NOT NULL),
    ADD CHECK (service_account_id IS NULL OR (member_id IS NULL AND provider IS NULL)),
    ADD CHECK (service_account_id IS NULL
               OR (service_created_by_member_id = ANY(linked_members)
                   AND service_responsible_member_id = ANY(linked_members)));

-- The snapshot of a service account is as frozen as a connected account's.
CREATE OR REPLACE FUNCTION access_review_guard_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (OLD.linked_members, OLD.provider, OLD.fetched_at, OLD.email, OLD.groups, OLD.mfa, OLD.last_activity,
        OLD.service_account_id, OLD.service_created_by_member_id, OLD.service_responsible_member_id,
        OLD.service_responsible_active, OLD.service_created_at, OLD.service_rotated_at,
        OLD.service_scopes, OLD.service_grants)
       IS DISTINCT FROM
       (NEW.linked_members, NEW.provider, NEW.fetched_at, NEW.email, NEW.groups, NEW.mfa, NEW.last_activity,
        NEW.service_account_id, NEW.service_created_by_member_id, NEW.service_responsible_member_id,
        NEW.service_responsible_active, NEW.service_created_at, NEW.service_rotated_at,
        NEW.service_scopes, NEW.service_grants)
    THEN
        RAISE EXCEPTION 'access review snapshot is frozen' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$$;

-- Handing a service account to another member is an access event on the account, with the member
-- it came from and the member it went to.
ALTER TABLE access_events ADD COLUMN service_responsibility jsonb,
    ADD CHECK ((kind = 'service_account_reassigned') = (service_responsibility IS NOT NULL)),
    ADD CHECK (service_responsibility IS NULL OR (
        jsonb_typeof(service_responsibility) = 'object'
        AND jsonb_typeof(service_responsibility -> 'from') = 'string'
        AND jsonb_typeof(service_responsibility -> 'to') = 'string'));
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
                    CHECK ((%s) OR kind = %L)', installed, 'service_account_reassigned');

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_api_token_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_api_token_target_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_api_token_target_check
                    CHECK (CASE WHEN kind = %L
                           THEN api_token_id IS NOT NULL AND ai_assistant_tool IS NULL
                           ELSE (%s) END)', 'service_account_reassigned', installed);
END $$;
