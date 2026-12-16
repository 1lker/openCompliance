-- Last agreed pair, scoped to the exact deployment mapping. Never store provider tokens.
CREATE TABLE task_sync_links (
    workspace_id text NOT NULL REFERENCES workspaces(id),
    provider text NOT NULL CHECK (provider IN ('linear','asana')),
    remote_id text NOT NULL,
    record_kind text NOT NULL CHECK (record_kind IN ('task','action')),
    record_id bigint NOT NULL,
    owner_id text NOT NULL,
    completed boolean NOT NULL,
    conflict boolean NOT NULL DEFAULT false,
    PRIMARY KEY (workspace_id, provider, remote_id),
    UNIQUE (workspace_id, provider, record_kind, record_id)
);

CREATE TABLE task_sync_receipts (
    workspace_id text NOT NULL REFERENCES workspaces(id),
    digest bytea NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, digest)
);

ALTER TABLE access_events ADD COLUMN sync_record text;
DO $$
DECLARE previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L,%L,%L,%L,%L,%L,%L))',
        previous_check, 'linear_sync','asana_sync','linear_conflict','asana_conflict',
        'slack_conflict','slack_completed','slack_acknowledged'
    );
END;
$$;
