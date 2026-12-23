-- Tickets a member opens in the team's issue tracker from a failed test (Linear or Jira). It goes
-- one way: Open Compliance creates the ticket, keeps its link and reads its status. The connection
-- is separate from the read-only connectors and from task sync. Its token is sealed with the server
-- encryption secret (purpose connector-setting, AAD 'ticket-connection/v1' NUL workspace NUL
-- provider NUL account) and never returned; every ticket goes to the one team or project named here.
CREATE TABLE ticket_connections (
    workspace_id text PRIMARY KEY REFERENCES workspaces(id),
    provider text NOT NULL CHECK (provider IN ('linear', 'jira')),
    -- The Linear organization or the Jira cloud ID, and the name people know it by.
    account_id text NOT NULL CHECK (length(account_id) BETWEEN 1 AND 200),
    account_name text NOT NULL CHECK (length(account_name) BETWEEN 1 AND 200),
    -- The Atlassian account the Jira token belongs to.
    account_email text CHECK (length(account_email) BETWEEN 3 AND 254),
    target_id text NOT NULL CHECK (length(target_id) BETWEEN 1 AND 200),
    target_name text NOT NULL CHECK (length(target_name) BETWEEN 1 AND 200),
    issue_type_id text CHECK (length(issue_type_id) BETWEEN 1 AND 200),
    issue_type_name text CHECK (length(issue_type_name) BETWEEN 1 AND 200),
    sealed_token bytea NOT NULL CHECK (octet_length(sealed_token) BETWEEN 1 AND 16384),
    -- When the tracker first refused the key (it expired, was revoked or lost the team or project);
    -- null while the key works.
    key_refused_at timestamptz,
    updated_by_member_id text NOT NULL CHECK (btrim(updated_by_member_id) <> ''),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK ((provider = 'jira') = (account_email IS NOT NULL)),
    CHECK ((provider = 'jira') = (issue_type_id IS NOT NULL)),
    CHECK ((issue_type_id IS NULL) = (issue_type_name IS NULL))
);

-- One row per ticket. `sending` holds the test while the tracker is being called, so two members
-- never open two tickets for one failure. `unconfirmed` is one whose answer never came, so it may
-- exist; `removed` is one in the tracker's trash; `not_visible` one the key was not shown, which may
-- be deleted, moved or hidden and is read again; `unfollowed` was open when its connection was
-- removed or sent elsewhere. A ticket never changes a test result.
CREATE TABLE test_tickets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id text NOT NULL REFERENCES workspaces(id),
    rule_id text NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 256),
    provider text NOT NULL CHECK (provider IN ('linear', 'jira')),
    account_id text NOT NULL,
    target_id text NOT NULL,
    state text NOT NULL DEFAULT 'sending'
        CHECK (state IN ('sending', 'unconfirmed', 'open', 'closed', 'removed', 'not_visible', 'unfollowed')),
    remote_id text,
    remote_key text,
    url text CHECK (starts_with(url, 'https://')),
    -- The status as the tracker names it; null when it could not be read yet.
    status_name text,
    status_read_at timestamptz,
    -- When the status was last asked for, answered or not, so one failing ticket never holds up others.
    status_tried_at timestamptz,
    opened_by_member_id text NOT NULL,
    opened_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK ((state IN ('sending', 'unconfirmed')) = (remote_id IS NULL)),
    CHECK ((remote_id IS NULL) = (remote_key IS NULL)),
    CHECK ((remote_id IS NULL) = (url IS NULL))
);
CREATE UNIQUE INDEX test_tickets_one_open ON test_tickets (workspace_id, rule_id)
    WHERE state IN ('sending', 'open');
CREATE INDEX test_tickets_latest ON test_tickets (workspace_id, rule_id, opened_at DESC);

DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L))',
        previous_check,
        'test_ticket_requested'
    );
END $$;
