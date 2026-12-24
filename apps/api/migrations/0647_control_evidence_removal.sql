-- A document or a check linked to a control by mistake can be taken off it again. The row stays: it keeps who linked
-- the evidence and when, and an audit that already holds the document still refers to it. From removed_at on it no
-- longer counts for the control or for the evidence item it was linked to.
ALTER TABLE control_document_pins
    ADD COLUMN removed_at timestamptz,
    ADD COLUMN removed_by_member_id text,
    ADD CONSTRAINT control_document_pins_removal_check
        CHECK ((removed_at IS NULL) = (removed_by_member_id IS NULL));

ALTER TABLE control_evidence_links
    ADD COLUMN removed_at timestamptz,
    ADD COLUMN removed_by_member_id text,
    ADD CONSTRAINT control_evidence_links_removal_check
        CHECK ((removed_at IS NULL) = (removed_by_member_id IS NULL));

-- The same evidence can be linked again after it was removed.
ALTER TABLE control_evidence_links
    DROP CONSTRAINT control_evidence_links_workspace_id_control_id_control_revi_key;
CREATE UNIQUE INDEX control_evidence_links_standing
    ON control_evidence_links (workspace_id, control_id, control_revision, check_id, evidence_revision_digest)
    WHERE removed_at IS NULL;
DROP INDEX control_document_pins_migration_dedup;
CREATE UNIQUE INDEX control_document_pins_migration_dedup
    ON control_document_pins (workspace_id, control_id, document_id, document_version, content_digest, evidence_on)
    WHERE request_id LIKE 'migration:%' AND removed_at IS NULL;

-- control_evidence_removed: audit_item_id is 'document:<pin>' or 'check:<link>', the row that keeps what was removed.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L)',
        installed, 'control_evidence_removed'
    );
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_control_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_control_target_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_control_target_check CHECK (
             CASE WHEN kind = %L
                 THEN control_id IS NOT NULL AND control_revision IS NOT NULL AND control_revision > 0
                      AND audit_item_id IS NOT NULL AND audit_item_id ~ ''^(document|check):[1-9][0-9]*$''
                      AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL
                      AND applicability_statement_id IS NULL
                 ELSE (%s)
             END)',
        'control_evidence_removed', installed
    );
END $$;
