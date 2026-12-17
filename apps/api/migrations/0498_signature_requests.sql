-- Published documents are independent from draft sign-off and acknowledgements.
CREATE TABLE signing_requests (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    requester text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    title text NOT NULL,
    policy_id bigint,
    revision integer,
    source_hash text NOT NULL CHECK (source_hash ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (workspace_id,id),
    UNIQUE (workspace_id,id,source_hash),
    CHECK ((policy_id IS NULL) = (revision IS NULL)),
    FOREIGN KEY (workspace_id,policy_id,revision) REFERENCES program_policy_revisions
);
CREATE TABLE signing_recipients (
    workspace_id text NOT NULL,
    request_id bigint NOT NULL,
    member_id text NOT NULL,
    PRIMARY KEY (workspace_id,request_id,member_id),
    FOREIGN KEY (workspace_id,request_id) REFERENCES signing_requests
);
CREATE INDEX signing_inbox ON signing_recipients (workspace_id,member_id,request_id);
CREATE TABLE signing_views (
    workspace_id text NOT NULL,
    request_id bigint NOT NULL,
    member_id text NOT NULL,
    session_ref text NOT NULL,
    viewed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (workspace_id,request_id,member_id,session_ref),
    FOREIGN KEY (workspace_id,request_id,member_id) REFERENCES signing_recipients
);
CREATE TABLE signing_confirmations (
    workspace_id text NOT NULL,
    request_id bigint NOT NULL,
    member_id text NOT NULL,
    full_name text NOT NULL CHECK (length(full_name) BETWEEN 1 AND 160),
    signed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    session_ref text NOT NULL,
    source_ip inet NOT NULL,
    user_agent text NOT NULL,
    source_hash text NOT NULL,
    PRIMARY KEY (workspace_id,request_id,member_id),
    FOREIGN KEY (workspace_id,request_id,member_id) REFERENCES signing_recipients,
    FOREIGN KEY (workspace_id,request_id,member_id,session_ref) REFERENCES signing_views,
    FOREIGN KEY (workspace_id,request_id,source_hash) REFERENCES signing_requests(workspace_id,id,source_hash)
);
CREATE TABLE document_seal_keys (
    workspace_id text PRIMARY KEY,
    public_key bytea NOT NULL CHECK (octet_length(public_key)=32),
    sealed_private_key bytea NOT NULL
);
-- One terminal outcome. Verification remains independent of the current key.
CREATE TABLE signing_outcomes (
    workspace_id text NOT NULL,
    request_id bigint NOT NULL,
    actor text NOT NULL,
    ended_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    state text NOT NULL CHECK (state IN ('cancelled','refused','completed')),
    file_hash text,
    key_id text,
    public_key bytea,
    signature bytea,
    PRIMARY KEY (workspace_id,request_id),
    FOREIGN KEY (workspace_id,request_id) REFERENCES signing_requests,
    CHECK (CASE WHEN state='completed' THEN
        num_nonnulls(file_hash,key_id,public_key,signature)=4 AND file_hash ~ '^[0-9a-f]{64}$'
        AND octet_length(public_key)=32 AND octet_length(signature)=64
        ELSE num_nonnulls(file_hash,key_id,public_key,signature)=0 END)
);
DO $$
DECLARE
    relation_name text;
    previous_check text;
BEGIN
    FOREACH relation_name IN ARRAY ARRAY['signing_requests','signing_recipients','signing_views','signing_confirmations','signing_outcomes'] LOOP
        EXECUTE format('CREATE TRIGGER immutable BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION protect_signed_document()', relation_name);
    END LOOP;
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check FROM pg_constraint
        WHERE conrelid='access_events'::regclass AND conname='access_events_kind_check';
    ALTER TABLE access_events ADD COLUMN signing_request_id bigint,
        ADD FOREIGN KEY (workspace_id,signing_request_id) REFERENCES signing_requests,
        ADD CONSTRAINT access_events_signing_target_check CHECK (
            (signing_request_id IS NOT NULL) = (kind IN (
                'signature_requested','signature_confirmed','signature_refused','signature_cancelled',
                'signature_downloaded','signature_completed'))
        ),
        DROP CONSTRAINT access_events_kind_check;
    EXECUTE format($check$ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK (
        (%s) OR kind IN (%L,%L,%L,%L,%L,%L))$check$, previous_check,
        'signature_requested','signature_confirmed','signature_refused','signature_cancelled',
        'signature_downloaded','signature_completed');
END $$;
