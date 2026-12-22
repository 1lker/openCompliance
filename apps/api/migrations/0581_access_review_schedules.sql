-- A review of connected systems or of the workspace's members can repeat: a schedule starts the
-- next one with the same systems and reviewers, due as many days after its start as the first.
CREATE TABLE access_review_schedules (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    id bigint GENERATED ALWAYS AS IDENTITY,
    system_name text NOT NULL CHECK (btrim(system_name) <> '' AND length(system_name) <= 160),
    -- Only sources the server reads itself: a pasted or uploaded list would repeat old accounts.
    source text NOT NULL CHECK (source IN ('workspace_members', 'connected')),
    providers text[] NOT NULL,
    reviewer_member_id text NOT NULL CHECK (btrim(reviewer_member_id) <> ''),
    -- The systems with a reviewer of their own: {provider: member}.
    system_reviewers jsonb NOT NULL CHECK (jsonb_typeof(system_reviewers) = 'object'),
    repeat_interval text NOT NULL CHECK (repeat_interval IN ('monthly', 'quarterly', 'half_yearly', 'yearly')),
    due_days integer NOT NULL CHECK (due_days >= 0),
    -- The day the first review started; every later start counts its months from here.
    first_on date NOT NULL,
    next_on date NOT NULL CHECK (next_on > first_on),
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    -- The systems whose accounts could not be read when the review was last due to start.
    failed_providers text[],
    failed_at timestamptz,
    ended_by_member_id text,
    ended_at timestamptz,
    PRIMARY KEY (workspace_id, id),
    CHECK ((source = 'connected') = (cardinality(providers) > 0)),
    CHECK ((failed_providers IS NULL) = (failed_at IS NULL)),
    CHECK ((ended_by_member_id IS NULL) = (ended_at IS NULL))
);

CREATE INDEX access_review_schedules_due ON access_review_schedules (next_on) WHERE ended_at IS NULL;

ALTER TABLE access_reviews
    ADD COLUMN schedule_id bigint,
    ADD FOREIGN KEY (workspace_id, schedule_id) REFERENCES access_review_schedules (workspace_id, id);

-- The reviewer of this account's system, when it is not the review's own reviewer.
ALTER TABLE access_review_accounts
    ADD COLUMN reviewer_member_id text CHECK (btrim(reviewer_member_id) <> ''),
    ADD CHECK (reviewer_member_id IS NULL OR provider IS NOT NULL);

CREATE INDEX access_review_accounts_by_reviewer
    ON access_review_accounts (workspace_id, reviewer_member_id, review_id) WHERE reviewer_member_id IS NOT NULL;

-- Who reviews an account is frozen with it.
CREATE FUNCTION access_review_guard_reviewer() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.reviewer_member_id IS DISTINCT FROM NEW.reviewer_member_id THEN
        RAISE EXCEPTION 'access review snapshot is frozen' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER access_review_reviewer_guarded
    BEFORE UPDATE ON access_review_accounts
    FOR EACH ROW EXECUTE FUNCTION access_review_guard_reviewer();

-- The sign-off is independent of every reviewer, not only of the review's own.
CREATE FUNCTION access_review_guard_signer() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.signed_off_at IS NOT NULL AND EXISTS (
        SELECT 1 FROM access_review_accounts
         WHERE workspace_id = OLD.workspace_id AND review_id = OLD.id
           AND reviewer_member_id = NEW.signed_off_by_member_id
    ) THEN
        RAISE EXCEPTION 'access review % is signed off by one of its reviewers', OLD.id USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER access_review_signer_guarded
    BEFORE UPDATE OF signed_off_at ON access_reviews
    FOR EACH ROW EXECUTE FUNCTION access_review_guard_signer();

-- Program management is told when a scheduled review could not start.
DO $$
DECLARE
    c record;
BEGIN
    FOR c IN SELECT conrelid::regclass AS tbl, conname, pg_get_expr(conbin, conrelid) AS rule
        FROM pg_constraint
        WHERE (conrelid = 'notification_events'::regclass AND conname = 'notification_events_event_kind_check')
           OR (conrelid = 'in_app_notifications'::regclass AND conname = 'in_app_notifications_event_kind_check')
           OR (conrelid = 'notification_deliveries'::regclass AND conname = 'notification_deliveries_event_check')
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I, ADD CONSTRAINT %I
                        CHECK ((%s) OR %s = ''access_review_not_started'')',
            c.tbl, c.conname, c.conname, c.rule,
            CASE WHEN c.tbl = 'notification_deliveries'::regclass THEN 'event' ELSE 'event_kind' END);
    END LOOP;
END $$;
