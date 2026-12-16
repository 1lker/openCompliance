-- An approval freezes one ISMS register as a whole: the current revision of every record of the
-- register that is not retired, as canonical JSON with its SHA-256 digest. Approvals are only
-- ever added; the next approval of a register takes the next sequence number. `single_operator`
-- marks an approval by a member who recorded the current revision of a record it froze.
CREATE TABLE isms_register_approvals (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    kind text NOT NULL CHECK (kind IN ('context', 'parties', 'roles', 'metrics', 'software', 'continuity')),
    sequence integer NOT NULL CHECK (sequence > 0),
    records jsonb NOT NULL CHECK (jsonb_typeof(records) = 'array' AND jsonb_array_length(records) > 0),
    content_digest text NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    note text CHECK (note IS NULL OR length(note) BETWEEN 1 AND 2000),
    approved_by_member_id text NOT NULL,
    single_operator boolean NOT NULL,
    approved_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, kind, sequence),
    UNIQUE (workspace_id, approved_by_member_id, request_id)
);

CREATE FUNCTION isms_register_approvals_append_only() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = '55000';
END
$$;

CREATE TRIGGER isms_register_approvals_append_only
    BEFORE UPDATE OR DELETE ON isms_register_approvals
    FOR EACH ROW EXECUTE FUNCTION isms_register_approvals_append_only();

-- An approval names the approval it recorded. An export names its register and the approval it
-- exported, or `current` for the register's records as they are now.
ALTER TABLE access_events ADD CONSTRAINT isms_register_approval_target_check CHECK (
    kind <> 'isms_register_approved' OR
    (audit_engagement_id IS NULL AND audit_item_id IS NOT NULL AND audit_item_id ~ '^[1-9][0-9]*$')
);
ALTER TABLE access_events ADD CONSTRAINT isms_register_export_target_check CHECK (
    kind <> 'isms_register_exported' OR
    (audit_engagement_id IS NULL AND audit_item_id IS NOT NULL
     AND audit_item_id ~ '^(context|parties|roles|metrics|software|continuity):(current|[1-9][0-9]*)$')
);

-- Extend the installed constraint without dropping event kinds added by intervening migrations.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L))',
        previous_check, 'isms_register_approved', 'isms_register_exported'
    );
END;
$$;
