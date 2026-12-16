-- A post and its recipients are committed together. Retrying the same publish cannot mail twice.
CREATE TABLE trust_center_updates (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    request_id text NOT NULL,
    published_by_member_id text NOT NULL,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    body text NOT NULL CHECK (length(body) BETWEEN 1 AND 4000),
    published_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, request_id)
);

CREATE TABLE trust_center_subscribers (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    email text NOT NULL CHECK (length(email) BETWEEN 3 AND 254),
    language text NOT NULL CHECK (language IN ('en', 'tr')),
    requested_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    confirmed_at timestamptz,
    PRIMARY KEY (workspace_id, id)
);
CREATE UNIQUE INDEX trust_center_subscriber_address ON trust_center_subscribers (workspace_id, lower(email));
CREATE INDEX trust_center_unconfirmed ON trust_center_subscribers (requested_at) WHERE confirmed_at IS NULL;

-- A missing update_id means a confirmation email. Only digests are kept, one per attempt,
-- so even an older update's unsubscribe link works until that subscription is removed.
CREATE TABLE trust_center_mail (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL,
    subscriber_id bigint NOT NULL,
    update_id bigint,
    token_digests bytea[] NOT NULL DEFAULT '{}' CHECK (cardinality(token_digests) <= 7),
    attempts integer NOT NULL DEFAULT 0,
    next_attempt timestamptz DEFAULT statement_timestamp(),
    FOREIGN KEY (workspace_id, subscriber_id)
        REFERENCES trust_center_subscribers (workspace_id, id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, update_id) REFERENCES trust_center_updates (workspace_id, id),
    UNIQUE NULLS NOT DISTINCT (workspace_id, subscriber_id, update_id)
);
CREATE INDEX trust_center_mail_tokens ON trust_center_mail USING gin (token_digests);
CREATE INDEX trust_center_mail_due ON trust_center_mail (next_attempt, id) WHERE next_attempt IS NOT NULL;

-- One fixed-size counter per public form and workspace. Never record visitor IPs or form data.
CREATE TABLE trust_center_intake_limits (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    kind text NOT NULL CHECK (kind IN ('privacy', 'subscription')),
    started_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    submissions integer NOT NULL DEFAULT 1,
    PRIMARY KEY (workspace_id, kind)
);
