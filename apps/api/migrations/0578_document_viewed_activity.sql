-- A document version shown in the app is recorded as document_viewed, apart from document_downloaded
-- (a copy taken). Both constraints are restated from the ones installed, so kinds and rules that
-- later migrations added stay.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
        WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L)',
        installed, 'document_viewed'
    );

    -- A viewed version names its document and version, like a download outside an audit engagement.
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
        WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_document_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_document_target_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_document_target_check CHECK (
            CASE WHEN kind = %L
            THEN document_id IS NOT NULL AND document_version IS NOT NULL
                 AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL
                 AND audit_item_id IS NULL AND control_id IS NULL AND control_revision IS NULL
                 AND applicability_statement_id IS NULL AND policy_id IS NULL AND policy_revision IS NULL
            ELSE (%s) END)',
        'document_viewed', installed
    );
END $$;
