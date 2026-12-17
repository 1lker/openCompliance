-- A separate lock avoids upgrading the member or workspace locks held by ordinary writers.
CREATE TABLE workspace_lifecycle (
    workspace_id text PRIMARY KEY REFERENCES workspaces(id),
    suspended_at timestamptz
);
INSERT INTO workspace_lifecycle(workspace_id) SELECT id FROM workspaces;
CREATE TABLE platform_deleted_workspaces (
    id text PRIMARY KEY,
    deleted_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    deleting_transaction xid8 NOT NULL DEFAULT pg_current_xact_id()
);

CREATE FUNCTION initialize_workspace_lifecycle() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- A concurrent INSERT can wait on the old workspace tuple and outlive the
    -- snapshot in provision. Recheck after insertion, also for legacy seeders.
    IF EXISTS (SELECT 1 FROM platform_deleted_workspaces WHERE id = NEW.id) THEN
        RAISE EXCEPTION 'Workspace ID retired' USING ERRCODE = '23505',
            CONSTRAINT = 'platform_retired_id';
    END IF;
    INSERT INTO workspace_lifecycle(workspace_id) VALUES (NEW.id);
    RETURN NEW;
END $$;
CREATE TRIGGER initialize_workspace_lifecycle AFTER INSERT ON workspaces
    FOR EACH ROW EXECUTE FUNCTION initialize_workspace_lifecycle();

-- Deliberately independent of the company and its retention settings. Only fixed operation
-- names, server-generated request IDs, workspace IDs and outcomes are retained.
CREATE TABLE platform_calls (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    operation text NOT NULL,
    authorized boolean NOT NULL,
    target text,
    status integer
);
-- A delivery retry replaces only the unused credential originally queued here.
-- The invitation itself is never stored in plaintext.
CREATE TABLE platform_invitation_deliveries (
    workspace_id text PRIMARY KEY,
    member_id text NOT NULL,
    email text NOT NULL,
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    retry_at timestamptz NOT NULL DEFAULT statement_timestamp() + interval '5 minutes',
    expires_at timestamptz NOT NULL DEFAULT statement_timestamp() + interval '24 hours',
    FOREIGN KEY (workspace_id, member_id) REFERENCES workspace_members ON DELETE CASCADE
);
CREATE INDEX platform_invitation_due ON platform_invitation_deliveries(retry_at);

CREATE TABLE company_signup_requests (
    id text PRIMARY KEY,
    company text NOT NULL CHECK (length(company) BETWEEN 1 AND 160),
    administrator text NOT NULL CHECK (length(administrator) BETWEEN 1 AND 160),
    email text NOT NULL,
    confirmation_digest bytea UNIQUE CHECK (octet_length(confirmation_digest) = 32),
    confirmed_at timestamptz,
    expires_at timestamptz NOT NULL,
    CHECK ((confirmation_digest IS NULL) = (confirmed_at IS NOT NULL))
);
CREATE INDEX company_signup_expiry ON company_signup_requests(expires_at);
CREATE UNIQUE INDEX company_signup_confirmed_email ON company_signup_requests(lower(email))
    WHERE confirmed_at IS NOT NULL;

DO $$
DECLARE installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
        WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
        CHECK ((%s) OR kind IN (%L,%L,%L,%L,%L,%L))', installed,
        'platform_workspace_created','platform_workspace_suspended','platform_workspace_resumed',
        'platform_workspace_deleted','platform_service_account_created','platform_request_refused');
END $$;

-- A delete may pass the append-only guards only inside the transaction that retires
-- this exact company. Never turn off triggers, even for a single statement.
DO $$
DECLARE
    guard regprocedure;
    definition text;
BEGIN
    FOREACH guard IN ARRAY ARRAY[
        'incident_timeline_immutable()'::regprocedure, 'access_review_guard_review()'::regprocedure,
        'access_review_guard_account()'::regprocedure, 'audit_population_append_only()'::regprocedure,
        'audit_population_frozen()'::regprocedure, 'audit_request_message_append_only()'::regprocedure,
        'audit_request_answer_settled()'::regprocedure, 'security_questionnaire_guard()'::regprocedure,
        'security_questionnaire_question_guard()'::regprocedure,
        'isms_register_approvals_append_only()'::regprocedure, 'protect_signed_document()'::regprocedure
    ] LOOP
        definition := pg_get_functiondef(guard);
        IF strpos(definition, 'BEGIN') = 0 THEN RAISE EXCEPTION 'Unknown immutability guard'; END IF;
        EXECUTE regexp_replace(definition, 'BEGIN', $body$BEGIN
            IF TG_OP = 'DELETE' AND EXISTS (
                SELECT 1 FROM platform_deleted_workspaces d
                WHERE d.id = OLD.workspace_id AND d.deleting_transaction = pg_current_xact_id()
            ) THEN RETURN OLD; END IF;
        $body$);
    END LOOP;
END $$;

-- Delete the whole foreign-key graph as one statement. Immediate NO ACTION constraints
-- (including the token/service-account cycle) see its final state. A newly introduced
-- dependency that cannot be removed aborts the transaction, including the retirement marker.
CREATE FUNCTION delete_suspended_workspace(target_id text, call_id bigint) RETURNS boolean
LANGUAGE plpgsql AS $$
DECLARE
    deletes text;
BEGIN
    IF target_id IN ('demo','approval-example') OR NOT EXISTS (
        SELECT 1 FROM platform_calls WHERE id = call_id AND authorized AND target = target_id
          AND operation = 'delete' AND status IS NULL FOR UPDATE
    ) THEN RETURN false; END IF;
    PERFORM 1 FROM workspace_lifecycle WHERE workspace_id = target_id
        AND suspended_at <= statement_timestamp() - interval '720 hours' FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM 1 FROM workspaces WHERE id = target_id FOR UPDATE;
    IF EXISTS (SELECT 1 FROM evidence_legal_holds WHERE workspace_id = target_id AND released_at IS NULL)
        THEN RETURN false; END IF;
    INSERT INTO platform_deleted_workspaces(id) VALUES (target_id);
    -- clear_custom_role writes Activity on member deletion. Clear the assignment
    -- first, without changing role or presets, so no CTE ordering can emit a late FK.
    UPDATE workspace_members SET custom_role_id = NULL
        WHERE workspace_id = target_id AND custom_role_id IS NOT NULL;
    -- Consent history is keyed by site rather than workspace.
    DELETE FROM cookie_decisions WHERE site_key IN (SELECT site_key FROM cookie_sites WHERE workspace_id=target_id);
    DELETE FROM cookie_observations WHERE site_key IN (SELECT site_key FROM cookie_sites WHERE workspace_id=target_id);
    DELETE FROM cookie_notices WHERE site_key IN (SELECT site_key FROM cookie_sites WHERE workspace_id=target_id);
    -- These independent roots also store company data without a foreign key to workspaces.
    WITH RECURSIVE owned(rel) AS (
        SELECT unnest(ARRAY['workspaces'::regclass, 'document_signature_requests'::regclass,
            'oidc_login_attempts'::regclass, 'handoff_signing_keys'::regclass,
            'evidence_documents'::regclass, 'control_evidence_request_batches'::regclass,
            'program_owner_batches'::regclass, 'my_work_batches'::regclass,
            'member_handovers'::regclass]::oid[])
        UNION
        SELECT fk.conrelid FROM pg_constraint fk JOIN owned ON owned.rel = fk.confrelid
            WHERE fk.contype = 'f'
    )
    SELECT string_agg(format('d%s AS (DELETE FROM %I.%I WHERE workspace_id = $1)',
                             c.oid, n.nspname, c.relname), ',')
      INTO deletes
      FROM owned JOIN pg_class c ON c.oid = owned.rel
      JOIN pg_namespace n ON n.oid = c.relnamespace
      JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'workspace_id' AND NOT a.attisdropped
      WHERE c.relnamespace = (SELECT relnamespace FROM pg_class WHERE oid = 'workspaces'::regclass);
    EXECUTE 'WITH ' || deletes || ' DELETE FROM workspaces WHERE id = $1' USING target_id;
    RETURN true;
END $$;
