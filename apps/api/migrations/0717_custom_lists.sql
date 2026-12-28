-- Lists a workspace sends from its own systems, for custom tests to judge or compare with. Each
-- send replaces the whole list; only the latest one is kept.
CREATE TABLE custom_lists (
    workspace_id text NOT NULL CHECK (workspace_id <> 'demo'),
    id bigint GENERATED ALWAYS AS IDENTITY,
    -- Never changes: tests and their results name the list by it.
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 160 AND btrim(name) = name),
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 64),
    -- The latest accepted send; all null before the first.
    read_at timestamptz CHECK (isfinite(read_at)),
    received_at timestamptz,
    -- Whether the sender stated that the records are the whole list.
    complete boolean,
    -- How many records it held. Fewer stored ones mean that some were erased since.
    record_count integer CHECK (record_count >= 0),
    api_token_id bigint,
    idempotency_key text CHECK (idempotency_key ~ '^[a-z0-9_-]{1,64}$'),
    request_digest bytea CHECK (octet_length(request_digest) = 32),
    -- The columns the records hold, each with the type of its values.
    columns jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(columns) = 'array'),
    -- How many records the send before the latest one held.
    previous_count integer CHECK (previous_count >= 0),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, name),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    FOREIGN KEY (workspace_id, api_token_id) REFERENCES api_tokens (workspace_id, id),
    CHECK (num_nonnulls(read_at, received_at, complete, record_count, api_token_id,
                        idempotency_key, request_digest) IN (0, 7))
);

-- The records of a list's latest send. A record sent again keeps its row, so an erasure or a hold
-- goes on naming the same record.
CREATE TABLE custom_list_records (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    list_id bigint NOT NULL,
    record_key text NOT NULL CHECK (length(record_key) BETWEEN 1 AND 160),
    name text CHECK (length(name) BETWEEN 1 AND 160),
    email text CHECK (length(email) BETWEEN 1 AND 254),
    serial_number text CHECK (length(serial_number) BETWEEN 1 AND 160),
    fields jsonb NOT NULL CHECK (jsonb_typeof(fields) = 'object'),
    read_at timestamptz NOT NULL,
    -- When a later send left it out. It is kept only while a legal hold covers it, and no test
    -- reads it.
    left_at timestamptz,
    retention_due_at timestamptz,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, list_id, record_key),
    FOREIGN KEY (workspace_id, list_id) REFERENCES custom_lists (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX custom_list_records_retention_due ON custom_list_records (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL;

-- The lists a token with the push_records scope may send. A token may send no other list.
CREATE TABLE api_token_custom_lists (
    workspace_id text NOT NULL,
    token_id bigint NOT NULL,
    list_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, token_id, list_id),
    FOREIGN KEY (workspace_id, token_id) REFERENCES api_tokens (workspace_id, id),
    FOREIGN KEY (workspace_id, list_id) REFERENCES custom_lists (workspace_id, id) ON DELETE CASCADE
);

-- The records may describe people, so they are people records (PR.18): retention deletes a record
-- the given number of days after it was read, and an erasure deletes it by `custom_list_record:<id>`.
-- Extends set_evidence_retention_due_at() (from 0307), its other branches unchanged.
CREATE OR REPLACE FUNCTION set_evidence_retention_due_at() RETURNS trigger AS $$
DECLARE
    days integer;
    target_class evidence_retention_class;
    anchor timestamptz;
BEGIN
    target_class := TG_ARGV[0]::evidence_retention_class;
    IF TG_TABLE_NAME = 'checks' THEN
        anchor := NEW.checked_at;
    ELSIF TG_TABLE_NAME = 'azure_devops_identities' THEN
        anchor := NEW.last_seen_at;
    ELSIF TG_TABLE_NAME = 'azure_devops_pr_authors' THEN
        anchor := NEW.updated_at;
    ELSIF TG_TABLE_NAME = 'bitbucket_workspace_identities' THEN
        anchor := NEW.last_seen_at;
    ELSIF TG_TABLE_NAME = 'gitlab_project_identities' THEN
        anchor := NEW.last_seen_at;
    ELSIF TG_TABLE_NAME = 'gitlab_observed_mrs' THEN
        anchor := NEW.updated_at;
    ELSIF TG_TABLE_NAME = 'gitlab_retrospective_approvals' THEN
        anchor := NEW.approved_at;
    ELSIF TG_TABLE_NAME = 'evidence_document_versions' THEN
        anchor := NEW.uploaded_at;
    ELSIF TG_TABLE_NAME = 'workspace_member_profiles' THEN
        anchor := NEW.deactivated_at;
    ELSIF TG_TABLE_NAME = 'google_admin_accounts' THEN
        anchor := NEW.read_at;
    ELSIF TG_TABLE_NAME = 'hr_rosters' THEN
        anchor := NEW.as_of;
    ELSIF TG_TABLE_NAME = 'access_events' THEN
        anchor := NEW.occurred_at;
    ELSIF TG_TABLE_NAME = 'training_completion_snapshots' THEN
        anchor := NEW.as_of;
    ELSIF TG_TABLE_NAME = 'people_joins_screening_imports' THEN
        anchor := NEW.imported_at;
    ELSIF TG_TABLE_NAME = 'people_joins_training_imports' THEN
        anchor := NEW.imported_at;
    ELSIF TG_TABLE_NAME = 'assets' THEN
        anchor := NEW.last_seen_at;
    ELSIF TG_TABLE_NAME = 'custom_list_records' THEN
        anchor := NEW.read_at;
    END IF;

    IF anchor IS NULL THEN
        NEW.retention_due_at := NULL;
        RETURN NEW;
    END IF;

    PERFORM pg_advisory_xact_lock_shared(
        hashtextextended(
            'evidence-retention-rule:' || NEW.workspace_id || ':' || target_class::text,
            0
        )
    );

    SELECT retention_days INTO days
    FROM evidence_retention_rules
    WHERE workspace_id = NEW.workspace_id AND evidence_class = target_class;

    IF days IS NOT NULL THEN
        NEW.retention_due_at := anchor + make_interval(days => days);
    ELSE
        NEW.retention_due_at := NULL;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER custom_list_records_set_retention_due_at
    BEFORE INSERT OR UPDATE OF read_at ON custom_list_records
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('people_records');

-- Extend the installed constraints without dropping another provider, scope or kind of event.
DO $$
DECLARE
    c record;
    made constant text := $sql$kind IN ('custom_list_created', 'custom_list_removed', 'custom_list_sent')$sql$;
BEGIN
    FOR c IN SELECT conrelid::regclass AS on_table, conname, pg_get_expr(conbin, conrelid) AS installed
        FROM pg_constraint
        WHERE (conrelid = 'connector_check_records'::regclass
               AND conname = 'connector_check_records_provider_check')
           OR (conrelid = 'api_tokens'::regclass AND conname = 'service_account_scopes')
           OR (conrelid = 'access_events'::regclass
               AND conname IN ('access_events_kind_check', 'access_events_program_record_check',
                               'access_events_api_token_target_check'))
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK (%s)',
            c.on_table, c.conname, c.conname,
            CASE c.conname
                WHEN 'connector_check_records_provider_check' THEN
                    format('(%s) OR provider = %L', c.installed, 'custom_lists')
                WHEN 'service_account_scopes' THEN
                    replace(c.installed, $sql$'push_results'::text$sql$,
                            $sql$'push_results'::text, 'push_records'::text$sql$)
                WHEN 'access_events_kind_check' THEN format('(%s) OR %s', c.installed, made)
                WHEN 'access_events_program_record_check' THEN format(
                    'CASE WHEN %s THEN program_record IS NOT NULL AND jsonb_typeof(program_record) = ''object''
                     ELSE %s END', made, c.installed)
                ELSE format(
                    'CASE WHEN kind = ''custom_list_sent'' THEN api_token_id IS NOT NULL AND ai_assistant_tool IS NULL
                     ELSE %s END', c.installed)
            END);
    END LOOP;
END $$;
