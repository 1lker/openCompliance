-- What a visitor asked for, kept aside until they prove the address is theirs. Only then does it
-- become an access request the team sees. A row lives for a day after its
-- email went out and is deleted once confirmed.
CREATE TABLE trust_center_unconfirmed_requests (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    requester_email text NOT NULL CHECK (length(requester_email) BETWEEN 3 AND 254),
    request jsonb NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    -- One digest per attempt to send the email, so the link of an earlier attempt still works.
    token_digests bytea[] NOT NULL DEFAULT '{}' CHECK (cardinality(token_digests) <= 7),
    attempts integer NOT NULL DEFAULT 0,
    next_attempt timestamptz DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id)
);
CREATE INDEX trust_center_unconfirmed_requests_address
    ON trust_center_unconfirmed_requests (workspace_id, lower(requester_email), requested_at);
CREATE INDEX trust_center_unconfirmed_requests_age ON trust_center_unconfirmed_requests (requested_at);
CREATE INDEX trust_center_unconfirmed_requests_due
    ON trust_center_unconfirmed_requests (next_attempt, id) WHERE next_attempt IS NOT NULL;

-- How many confirmation emails an address that never confirmed its subscription was sent.
ALTER TABLE trust_center_subscribers
    ADD COLUMN confirmations_sent integer NOT NULL DEFAULT 1 CHECK (confirmations_sent > 0);

-- Addresses and domains whose requests are dropped.
ALTER TABLE trust_center_settings
    ADD COLUMN blocked_senders text[] NOT NULL DEFAULT '{}' CHECK (
        array_position(blocked_senders, NULL) IS NULL AND cardinality(blocked_senders) <= 200
    );

-- When the requester proved the address is theirs; null where the server could not ask. An email to
-- an address nobody confirmed repeats nothing the visitor wrote.
ALTER TABLE trust_center_access_requests ADD COLUMN email_confirmed_at timestamptz;
