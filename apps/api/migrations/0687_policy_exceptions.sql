-- Exceptions to a policy: who or what need not follow it, why and until when. A member who manages the
-- program proposes one and an approver decides it. It ends by itself after its last day, or earlier when
-- somebody ends it. A decision or an end is never changed or removed. Nothing here is read by a test.
CREATE TABLE policy_exceptions (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    policy_id bigint NOT NULL,
    -- The version in force when the exception was proposed.
    policy_revision integer NOT NULL,
    -- The person who is exempt, whose name is read from People, or a team, system or device in words.
    person_id bigint,
    subject text CHECK (length(subject) BETWEEN 1 AND 160),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    -- The last UTC day it is in force.
    expires_on date NOT NULL CHECK (expires_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    proposed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    proposed_by_member_id text NOT NULL,
    request_id text NOT NULL,
    renews_exception_id bigint,
    -- Withdrawn by its proposer or an administrator before a decision, or ended early after its approval.
    ended_at timestamptz,
    ended_by_member_id text,
    end_request_id text,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, policy_id, id),
    UNIQUE (workspace_id, proposed_by_member_id, request_id),
    UNIQUE (workspace_id, ended_by_member_id, end_request_id),
    FOREIGN KEY (workspace_id, policy_id, policy_revision)
        REFERENCES program_policy_revisions (workspace_id, policy_id, revision),
    FOREIGN KEY (workspace_id, person_id) REFERENCES policy_directory_people (workspace_id, id),
    FOREIGN KEY (workspace_id, policy_id, renews_exception_id)
        REFERENCES policy_exceptions (workspace_id, policy_id, id),
    CHECK (num_nonnulls(person_id, subject) = 1),
    CHECK (num_nonnulls(ended_at, ended_by_member_id, end_request_id) IN (0, 3)),
    CHECK (ended_at >= proposed_at)
);

CREATE INDEX policy_exceptions_renewals
    ON policy_exceptions (workspace_id, renews_exception_id) WHERE renews_exception_id IS NOT NULL;
CREATE INDEX policy_exceptions_person
    ON policy_exceptions (workspace_id, person_id) WHERE person_id IS NOT NULL;

CREATE TABLE policy_exception_decisions (
    workspace_id text NOT NULL,
    exception_id bigint NOT NULL,
    decision text NOT NULL CHECK (decision IN ('approved', 'rejected')),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    decided_by_member_id text NOT NULL,
    -- The proposer or the exempt person approved it because no other approver was left.
    single_operator boolean NOT NULL DEFAULT false,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, exception_id),
    UNIQUE (workspace_id, decided_by_member_id, request_id),
    FOREIGN KEY (workspace_id, exception_id) REFERENCES policy_exceptions (workspace_id, id),
    CHECK (NOT single_operator OR decision = 'approved')
);

CREATE TRIGGER policy_exception_decisions_append_only BEFORE UPDATE OR DELETE ON policy_exception_decisions
    FOR EACH ROW EXECUTE FUNCTION soc2_documents_append_only();
-- An exception changes once: when it is withdrawn or ended.
CREATE TRIGGER policy_exceptions_append_only BEFORE DELETE ON policy_exceptions
    FOR EACH ROW EXECUTE FUNCTION soc2_documents_append_only();
CREATE TRIGGER policy_exceptions_ended_once BEFORE UPDATE ON policy_exceptions
    FOR EACH ROW WHEN (
        OLD.ended_at IS NOT NULL OR NEW.ended_at IS NULL
        OR to_jsonb(OLD) - ARRAY['ended_at', 'ended_by_member_id', 'end_request_id']
           IS DISTINCT FROM to_jsonb(NEW) - ARRAY['ended_at', 'ended_by_member_id', 'end_request_id']
    ) EXECUTE FUNCTION soc2_documents_append_only();

-- Keep the event kinds and target rules that other migrations installed.
DO $$
DECLARE
    kinds constant text := '''policy_exception_proposed'', ''policy_exception_approved'',
        ''policy_exception_rejected'', ''policy_exception_withdrawn'', ''policy_exception_ended''';
    previous_check text;
    previous_target text;
    c record;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_target
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_policy_target_check';

    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
                    CHECK ((%s) OR kind IN (%s))', previous_check, kinds);

    ALTER TABLE access_events DROP CONSTRAINT access_events_policy_target_check;
    EXECUTE format($target$
        ALTER TABLE access_events ADD CONSTRAINT access_events_policy_target_check CHECK (
            CASE WHEN kind IN (%s) THEN
                policy_id IS NOT NULL AND policy_revision IS NOT NULL AND policy_revision > 0
                AND check_id IS NULL AND external_finding_id IS NULL
                AND audit_engagement_id IS NULL AND audit_item_id IS NULL
                AND control_id IS NULL AND control_revision IS NULL
                AND applicability_statement_id IS NULL AND actor_member_id IS NULL
            ELSE (%s) END
        )
    $target$, kinds, previous_target);

    -- Whoever looks after the policy is told before an exception ends.
    FOR c IN SELECT conrelid::regclass AS tbl, conname, pg_get_expr(conbin, conrelid) AS rule
        FROM pg_constraint
        WHERE (conrelid = 'notification_events'::regclass AND conname = 'notification_events_event_kind_check')
           OR (conrelid = 'in_app_notifications'::regclass AND conname = 'in_app_notifications_event_kind_check')
           OR (conrelid = 'notification_deliveries'::regclass AND conname = 'notification_deliveries_event_check')
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I, ADD CONSTRAINT %I
                        CHECK ((%s) OR %s = ''policy_exception_ending'')',
            c.tbl, c.conname, c.conname, c.rule,
            CASE WHEN c.tbl = 'notification_deliveries'::regclass THEN 'event' ELSE 'event_kind' END);
    END LOOP;
END $$;
