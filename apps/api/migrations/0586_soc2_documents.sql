-- The SOC 2 documents management writes and signs: the system description, the management
-- assertion and the bridge letter. Every save is a new revision that is never changed, an approval
-- freezes the revision it names, and a signed copy is a stored evidence document version linked to
-- an approved revision.
CREATE TABLE soc2_documents (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    kind text NOT NULL CHECK (kind IN ('system_description', 'management_assertion', 'bridge_letter')),
    report_type text NOT NULL CHECK (report_type IN ('type1', 'type2')),
    engagement_id text,
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    CHECK (kind <> 'bridge_letter' OR report_type = 'type2')
);

CREATE TABLE soc2_document_revisions (
    workspace_id text NOT NULL,
    document_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    details jsonb NOT NULL CHECK (jsonb_typeof(details) = 'object'),
    -- Each section's key, its text and the text the records gave when it was last compared.
    sections jsonb NOT NULL CHECK (jsonb_typeof(sections) = 'array' AND jsonb_array_length(sections) > 0),
    revised_by_member_id text NOT NULL,
    revised_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, document_id, revision),
    UNIQUE (workspace_id, revised_by_member_id, request_id),
    FOREIGN KEY (workspace_id, document_id) REFERENCES soc2_documents (workspace_id, id)
);

-- `single_operator` marks an approval by a member who edited the draft themselves.
CREATE TABLE soc2_document_approvals (
    workspace_id text NOT NULL,
    document_id bigint NOT NULL,
    revision integer NOT NULL,
    approved_by_member_id text NOT NULL,
    single_operator boolean NOT NULL,
    approved_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, document_id, revision),
    FOREIGN KEY (workspace_id, document_id, revision)
        REFERENCES soc2_document_revisions (workspace_id, document_id, revision)
);

-- A copy added by mistake is withdrawn, never deleted, so the history keeps it.
CREATE TABLE soc2_document_signed_copies (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    document_id bigint NOT NULL,
    revision integer NOT NULL,
    evidence_document_id bigint NOT NULL,
    evidence_document_version integer NOT NULL,
    added_by_member_id text NOT NULL,
    added_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    withdrawn_by_member_id text,
    withdrawn_at timestamptz,
    PRIMARY KEY (workspace_id, id),
    CHECK ((withdrawn_at IS NULL) = (withdrawn_by_member_id IS NULL)),
    FOREIGN KEY (workspace_id, document_id, revision)
        REFERENCES soc2_document_approvals (workspace_id, document_id, revision),
    FOREIGN KEY (workspace_id, evidence_document_id, evidence_document_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version)
);

CREATE UNIQUE INDEX soc2_document_signed_copies_current
    ON soc2_document_signed_copies
       (workspace_id, document_id, revision, evidence_document_id, evidence_document_version)
    WHERE withdrawn_at IS NULL;
-- Retention asks whether a stored version is a signed copy.
CREATE INDEX soc2_document_signed_copies_evidence
    ON soc2_document_signed_copies (workspace_id, evidence_document_id, evidence_document_version)
    WHERE withdrawn_at IS NULL;

-- A delete passes only inside the transaction that retires this exact company (0469).
CREATE FUNCTION soc2_documents_append_only() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND EXISTS (
        SELECT 1 FROM platform_deleted_workspaces d
        WHERE d.id = OLD.workspace_id AND d.deleting_transaction = pg_current_xact_id()
    ) THEN RETURN OLD; END IF;
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = '55000';
END
$$;

CREATE TRIGGER soc2_documents_append_only BEFORE UPDATE OR DELETE ON soc2_documents
    FOR EACH ROW EXECUTE FUNCTION soc2_documents_append_only();
CREATE TRIGGER soc2_document_revisions_append_only BEFORE UPDATE OR DELETE ON soc2_document_revisions
    FOR EACH ROW EXECUTE FUNCTION soc2_documents_append_only();
CREATE TRIGGER soc2_document_approvals_append_only BEFORE UPDATE OR DELETE ON soc2_document_approvals
    FOR EACH ROW EXECUTE FUNCTION soc2_documents_append_only();
-- A signed copy changes once: when it is withdrawn.
CREATE TRIGGER soc2_document_signed_copies_append_only BEFORE DELETE ON soc2_document_signed_copies
    FOR EACH ROW EXECUTE FUNCTION soc2_documents_append_only();
CREATE TRIGGER soc2_document_signed_copies_withdrawn_once BEFORE UPDATE ON soc2_document_signed_copies
    FOR EACH ROW WHEN (
        OLD.withdrawn_at IS NOT NULL OR NEW.withdrawn_at IS NULL
        OR (OLD.workspace_id, OLD.id, OLD.document_id, OLD.revision, OLD.evidence_document_id,
            OLD.evidence_document_version, OLD.added_by_member_id, OLD.added_at)
           IS DISTINCT FROM
           (NEW.workspace_id, NEW.id, NEW.document_id, NEW.revision, NEW.evidence_document_id,
            NEW.evidence_document_version, NEW.added_by_member_id, NEW.added_at)
    ) EXECUTE FUNCTION soc2_documents_append_only();

-- Each event names its document.
ALTER TABLE access_events ADD CONSTRAINT soc2_document_target_check CHECK (
    kind NOT IN ('soc2_document_saved', 'soc2_document_approved', 'soc2_document_exported',
                 'soc2_document_signed_copy_added', 'soc2_document_signed_copy_withdrawn') OR
    (audit_engagement_id IS NULL AND audit_item_id IS NOT NULL AND audit_item_id ~ '^[1-9][0-9]*$')
);

-- Extend the installed constraint without dropping event kinds added by other migrations.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L, %L, %L, %L))',
        previous_check, 'soc2_document_saved', 'soc2_document_approved', 'soc2_document_exported',
        'soc2_document_signed_copy_added', 'soc2_document_signed_copy_withdrawn'
    );
END;
$$;
