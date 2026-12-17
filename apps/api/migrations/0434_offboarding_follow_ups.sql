-- Offboarding follow-ups: overdue items in the work queue and one notice to their owner, proof
-- attached to a confirmation, and the leavers an audit sampled.

-- The items that are overdue now, kept in step with what a leaver's record derives: a background
-- sweep and every confirmation or withdrawal rewrite a leaver's rows. It is a reading aid for the
-- work queue, never evidence: the record itself is still derived when it is read. A row is
-- removed when its item is no longer overdue, and a row that appears is told to its owner once.
CREATE TABLE offboarding_overdue_items (
    workspace_id text NOT NULL,
    departure_id bigint NOT NULL,
    -- `connector:<provider/rule/target>` or `system:<id>`, as the record names the item.
    item_key text NOT NULL CHECK (length(item_key) BETWEEN 3 AND 620),
    item_name text NOT NULL CHECK (length(item_name) BETWEEN 1 AND 500),
    -- A checklist task's owner while they may still own it; nobody for an access removal.
    owner_member_id text,
    -- The last day the item was in time.
    deadline_on date NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, departure_id, item_key),
    FOREIGN KEY (workspace_id, departure_id)
        REFERENCES policy_directory_person_departures (workspace_id, id) ON DELETE CASCADE
);

-- Proof attached to a confirmation: evidence documents of the workspace, so the file keeps the
-- access checks, hashing and retention of every other uploaded document. A confirmation is never
-- changed, and neither is what it names as proof.
CREATE TABLE offboarding_confirmation_documents (
    workspace_id text NOT NULL,
    confirmation_id bigint NOT NULL,
    document_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, confirmation_id, document_id),
    FOREIGN KEY (workspace_id, confirmation_id)
        REFERENCES offboarding_confirmations (workspace_id, id),
    FOREIGN KEY (workspace_id, document_id) REFERENCES evidence_documents (workspace_id, id)
);

CREATE INDEX offboarding_confirmation_documents_document
    ON offboarding_confirmation_documents (workspace_id, document_id);

-- An overdue offboarding item is sent like any other due reminder. Restate each event list from
-- the rule the database holds now, so lists other migrations extended keep their entries.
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
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK ((%s) OR %s = ''offboarding_overdue'')',
            c.tbl, c.conname, c.conname, c.rule,
            CASE WHEN c.tbl = 'notification_deliveries'::regclass THEN 'event' ELSE 'event_kind' END);
    END LOOP;
END $$;
