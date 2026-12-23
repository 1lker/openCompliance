-- The last day a published Trust Center document is valid. After it, a framework that names the document as its
-- proof no longer reads "Compliant" on the public page. NULL is a document without an end.
ALTER TABLE trust_center_documents ADD COLUMN valid_until date;

ALTER TABLE access_events DROP CONSTRAINT access_events_trust_center_update_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_trust_center_update_check CHECK (
    CASE WHEN kind = 'trust_center_document_updated' THEN
        trust_center_changed_fields IS NOT NULL
        AND cardinality(trust_center_changed_fields) BETWEEN 1 AND 5
        AND trust_center_changed_fields <@ ARRAY['title', 'summary', 'version', 'access', 'valid_until']::text[]
        AND (
            (
                'version' = ANY(trust_center_changed_fields)
                AND trust_center_previous_document_version IS NOT NULL
                AND document_version IS NOT NULL
                AND trust_center_previous_document_version <> document_version
            )
            OR (
                NOT ('version' = ANY(trust_center_changed_fields))
                AND trust_center_previous_document_version IS NULL
            )
        )
    ELSE
        trust_center_changed_fields IS NULL
        AND trust_center_previous_document_version IS NULL
    END
);

-- What visitors read about the frameworks a withdrawn document proved, as the member who withdrew it chose.
ALTER TABLE access_events ADD COLUMN trust_center_unproven_status text
    CONSTRAINT access_events_trust_center_unproven_status_check CHECK (
        trust_center_unproven_status IS NULL
        OR (kind = 'trust_center_document_withdrawn'
            AND trust_center_unproven_status IN ('keep', 'in_progress', 'unset'))
    );

-- Program management is told before and after a proof ends.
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
                        CHECK ((%s) OR %s IN (''trust_center_proof_expiring'', ''trust_center_proof_expired''))',
            c.tbl, c.conname, c.conname, c.rule,
            CASE WHEN c.tbl = 'notification_deliveries'::regclass THEN 'event' ELSE 'event_kind' END);
    END LOOP;
END $$;
