-- A revision preserves the owner and linked titles as recorded, even after a rename or offboarding.
CREATE SEQUENCE governance_record_ids;
CREATE TABLE governance_revisions (
    workspace_id text NOT NULL REFERENCES workspaces(id),
    record_id bigint NOT NULL DEFAULT nextval('governance_record_ids'),
    revision integer NOT NULL CHECK (revision > 0),
    kind text NOT NULL CHECK (kind IN ('obligation', 'ai_system')),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    owner_member_id text NOT NULL,
    source text CHECK (length(source) BETWEEN 1 AND 160),
    requirement text CHECK (length(requirement) BETWEEN 1 AND 2000),
    provider text CHECK (length(provider) BETWEEN 1 AND 160),
    purpose text CHECK (length(purpose) BETWEEN 1 AND 2000),
    risk_category text CHECK (length(risk_category) BETWEEN 1 AND 160),
    data_used text CHECK (length(data_used) BETWEEN 1 AND 2000),
    CHECK (CASE kind WHEN 'obligation' THEN
        num_nonnulls(source, requirement) = 2 AND num_nonnulls(provider, purpose, risk_category, data_used) = 0
        ELSE num_nonnulls(source, requirement) = 0 AND num_nonnulls(provider, purpose, risk_category, data_used) = 4 END),
    links jsonb NOT NULL CHECK (jsonb_typeof(links) = 'array' AND jsonb_array_length(links) <= 30),
    actor_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL,
    PRIMARY KEY (workspace_id, record_id, revision),
    UNIQUE (workspace_id, actor_member_id, request_id)
);
ALTER SEQUENCE governance_record_ids OWNED BY governance_revisions.record_id;
CREATE INDEX governance_latest ON governance_revisions (workspace_id, kind, record_id DESC, revision DESC);

DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L)',
        previous_check, 'governance_recorded'
    );
END;
$$;
