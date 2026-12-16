-- Each draft inherits assignments, never decisions or signatures.
CREATE TABLE policy_participants (
    workspace_id text NOT NULL,
    policy_id bigint NOT NULL,
    revision integer NOT NULL,
    duty text NOT NULL CHECK (duty IN ('approver','signatory')),
    member_id text NOT NULL,
    assigned_by text NOT NULL,
    assigned_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (workspace_id, policy_id, revision, duty, member_id),
    FOREIGN KEY (workspace_id, policy_id, revision) REFERENCES program_policy_revisions
);

CREATE FUNCTION inherit_policy_participants() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO policy_participants (workspace_id,policy_id,revision,duty,member_id,assigned_by)
    SELECT workspace_id,policy_id,NEW.revision,duty,member_id,NEW.created_by_member_id
    FROM policy_participants WHERE (workspace_id,policy_id,revision) =
        (NEW.workspace_id,NEW.policy_id,NEW.revision-1);
    RETURN NEW;
END $$;
CREATE TRIGGER inherit_policy_participants AFTER INSERT ON program_policy_revisions
    FOR EACH ROW WHEN (NEW.revision > 1) EXECUTE FUNCTION inherit_policy_participants();

CREATE TABLE policy_votes (
    workspace_id text NOT NULL,
    policy_id bigint NOT NULL,
    revision integer NOT NULL,
    duty text NOT NULL DEFAULT 'approver' CHECK (duty='approver'),
    member_id text NOT NULL,
    request_id text NOT NULL,
    decision policy_review_decision NOT NULL,
    reason text NOT NULL,
    single_operator boolean NOT NULL,
    voted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (workspace_id,policy_id,revision,member_id),
    UNIQUE (workspace_id,policy_id,member_id,request_id),
    FOREIGN KEY (workspace_id,policy_id,revision,duty,member_id) REFERENCES policy_participants
);

-- An independent, frozen copy of exactly what the recipient sees.
CREATE TABLE document_signature_requests (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    document_kind text NOT NULL,
    document_id text NOT NULL,
    revision integer NOT NULL,
    member_id text NOT NULL,
    title text NOT NULL,
    content text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    viewed_at timestamptz,
    PRIMARY KEY (workspace_id,id),
    UNIQUE (workspace_id,document_kind,document_id,revision,member_id),
    UNIQUE (workspace_id,id,viewed_at)
);
CREATE INDEX signature_inbox ON document_signature_requests (workspace_id,member_id);

CREATE TABLE document_signatures (
    workspace_id text NOT NULL,
    request_id bigint NOT NULL,
    viewed_at timestamptz NOT NULL,
    consented_at timestamptz NOT NULL,
    signed_at timestamptz NOT NULL,
    full_name text NOT NULL CHECK (length(full_name) BETWEEN 1 AND 160),
    signed_pdf bytea NOT NULL,
    certificate bytea NOT NULL,
    PRIMARY KEY (workspace_id,request_id),
    FOREIGN KEY (workspace_id,request_id,viewed_at)
        REFERENCES document_signature_requests(workspace_id,id,viewed_at),
    CHECK (viewed_at <= consented_at AND consented_at <= signed_at)
);

CREATE FUNCTION protect_signed_document() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'Signed documents are immutable';
END $$;
CREATE TRIGGER protect_signed_document BEFORE UPDATE OR DELETE ON document_signatures
    FOR EACH ROW EXECUTE FUNCTION protect_signed_document();
CREATE TRIGGER protect_signature_request BEFORE UPDATE OR DELETE ON document_signature_requests
    FOR EACH ROW WHEN (OLD.viewed_at IS NOT NULL) EXECUTE FUNCTION protect_signed_document();

-- Keep event kinds and target rules installed by other migrations. The old target
-- check requires NULL policy fields for unknown kinds, so branch before applying it.
DO $$
DECLARE
    previous_check text;
    previous_target text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_target
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_policy_target_check';

    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
         CHECK ((%s) OR kind IN (%L, %L, %L, %L, %L, %L, %L))',
        previous_check,
        'policy_approver_added', 'policy_approver_removed',
        'policy_signatory_added', 'policy_signatory_removed',
        'policy_approval_recorded', 'policy_signature_viewed', 'policy_revision_signed'
    );

    ALTER TABLE access_events DROP CONSTRAINT access_events_policy_target_check;
    EXECUTE format($target$
        ALTER TABLE access_events ADD CONSTRAINT access_events_policy_target_check CHECK (
            CASE WHEN kind IN (
                'policy_approver_added', 'policy_approver_removed',
                'policy_signatory_added', 'policy_signatory_removed',
                'policy_approval_recorded', 'policy_signature_viewed', 'policy_revision_signed'
            ) THEN policy_id IS NOT NULL AND policy_revision IS NOT NULL AND policy_revision > 0
                AND check_id IS NULL AND external_finding_id IS NULL
                AND audit_engagement_id IS NULL AND audit_item_id IS NULL
                AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
                AND (actor_member_id IS NOT NULL) = (kind IN (
                    'policy_approver_added', 'policy_approver_removed',
                    'policy_signatory_added', 'policy_signatory_removed'
                ))
            ELSE (%s) END
        )
    $target$, previous_target);
END;
$$;
