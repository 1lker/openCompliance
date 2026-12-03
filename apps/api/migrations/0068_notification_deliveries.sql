-- One row per member and UTC day once that day's reminder digest has been prepared. The key
-- makes a second worker, or a repeated run on the same day, prepare nothing.
CREATE TABLE notification_digests (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    member_id text NOT NULL,
    digest_on date NOT NULL,
    prepared_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, member_id, digest_on)
);

-- Every message the server sends or decides not to send. The message holds titles, due dates
-- and links only; recipients' addresses are read when the message is sent.
CREATE TABLE notification_deliveries (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    event text NOT NULL CHECK (event IN ('work_digest', 'collection_incomplete', 'test')),
    channel text NOT NULL CHECK (channel IN ('email', 'webhook')),
    recipient_member_id text,
    dedupe_key text NOT NULL CHECK (length(dedupe_key) BETWEEN 1 AND 300),
    message jsonb NOT NULL CHECK (jsonb_typeof(message) = 'object'),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed', 'suppressed')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    failure text CHECK (failure IN (
        'unreachable', 'rejected', 'timeout', 'no_contact_address', 'member_inactive', 'not_configured',
        'before_setup'
    )),
    next_attempt_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    lease_expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    finished_at timestamptz,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, dedupe_key),
    CHECK (channel <> 'email' OR recipient_member_id IS NOT NULL),
    CHECK ((status = 'pending') = (finished_at IS NULL))
);

CREATE INDEX notification_deliveries_due
    ON notification_deliveries (next_attempt_at) WHERE status = 'pending';
CREATE INDEX notification_deliveries_log
    ON notification_deliveries (workspace_id, id DESC);

-- When each channel was first set up on this server. A collection alert raised before then is
-- recorded as not sent on that channel instead of arriving as a backlog.
CREATE TABLE notification_channels (
    channel text PRIMARY KEY CHECK (channel IN ('email', 'webhook')),
    set_up_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
