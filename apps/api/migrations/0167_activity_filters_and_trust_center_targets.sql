-- Activity log filtering indexes (IAN-131) and Trust Center document references on
-- `access_events` (IAN-475).

ALTER TABLE access_events
    ADD COLUMN trust_center_document_id text,
    ADD FOREIGN KEY (workspace_id, trust_center_document_id)
        REFERENCES trust_center_documents (workspace_id, id);

ALTER TABLE access_events ADD CONSTRAINT access_events_trust_center_document_check CHECK (
    trust_center_document_id IS NULL
    OR kind IN ('trust_center_document_published', 'trust_center_document_withdrawn')
);

-- Restate access_events_document_target_check (from 0067) to also permit document targets on
-- Trust Center publication and withdrawal events while keeping pre-existing rows valid.
ALTER TABLE access_events DROP CONSTRAINT access_events_document_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_document_target_check CHECK (
    CASE WHEN kind = 'document_uploaded'
    THEN document_id IS NOT NULL AND document_version IS NOT NULL
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
         AND policy_id IS NULL AND policy_revision IS NULL
    WHEN kind = 'document_downloaded'
    THEN document_id IS NOT NULL AND document_version IS NOT NULL
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
         AND policy_id IS NULL AND policy_revision IS NULL
    WHEN kind = 'document_access_denied'
    THEN check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
         AND policy_id IS NULL AND policy_revision IS NULL
    WHEN kind IN ('trust_center_document_published', 'trust_center_document_withdrawn')
    THEN (document_id IS NULL) = (document_version IS NULL)
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
         AND policy_id IS NULL AND policy_revision IS NULL
    ELSE document_id IS NULL AND document_version IS NULL
    END
);

CREATE INDEX access_events_workspace_occurred
    ON access_events (workspace_id, occurred_at DESC, id DESC);

CREATE INDEX access_events_workspace_kind
    ON access_events (workspace_id, kind, id DESC);

CREATE INDEX access_events_workspace_control
    ON access_events (workspace_id, control_id, id DESC)
    WHERE control_id IS NOT NULL;

CREATE INDEX access_events_workspace_actor
    ON access_events (workspace_id, COALESCE(actor_member_id, member_id), id DESC);
