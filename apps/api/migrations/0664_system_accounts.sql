-- The accounts people hold in the connected systems, read every day, so the list under People does
-- not wait for an access review. It keeps when an account was first and last listed, and when its
-- access ended. Only what an access review may freeze of an account is kept.

-- What was last read of one connected system.
CREATE TABLE system_account_sources (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    provider text NOT NULL CHECK (length(provider) BETWEEN 1 AND 40),
    -- The digest of what the kept list was read from, such as the organization. A list read from
    -- another one is not shown, and an account it does not name has not lost its access.
    scope text CHECK (length(scope) = 64),
    -- As of when the kept list is: the end of the last read that was complete.
    read_at timestamptz,
    -- The digest of the connection of the latest attempt, which a new secret changes, whether it read anything or not.
    attempted_connection text NOT NULL CHECK (length(attempted_connection) = 64),
    attempted_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    -- Whether the latest attempt read nothing. The list of the last complete read stays.
    failed boolean NOT NULL DEFAULT false,
    next_read_at timestamptz NOT NULL,
    PRIMARY KEY (workspace_id, provider),
    CHECK ((scope IS NULL) = (read_at IS NULL))
);

CREATE TABLE system_accounts (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    provider text NOT NULL,
    -- The system's own ID of the account, or what the system calls it when it states no ID.
    account_key text NOT NULL CHECK (length(account_key) BETWEEN 1 AND 2000),
    account text NOT NULL CHECK (length(account) BETWEEN 1 AND 2000),
    -- The system's own user name when `account` says more than that. Matches the account to a person.
    user_name text,
    display_name text,
    email text,
    -- The roles and groups the system states. Empty when it states none.
    roles text[] NOT NULL DEFAULT '{}',
    reach text NOT NULL CHECK (reach IN ('high', 'usual', 'unknown')),
    -- Whether two-factor sign-in is on; null when the system does not say.
    mfa boolean,
    last_activity timestamptz,
    -- The workspace members the account belongs to.
    linked_members text[] NOT NULL DEFAULT '{}',
    first_listed_at timestamptz NOT NULL,
    last_listed_at timestamptz NOT NULL,
    -- Whether the system lists the account as one that cannot sign in.
    blocked boolean NOT NULL DEFAULT false,
    -- The first read that found it blocked after one that did not; null when nobody saw it change.
    blocked_at timestamptz,
    -- The first complete read that no longer listed it.
    closed_at timestamptz,
    -- The first read that no longer covered it, such as after a change of the organization. It is not
    -- listed, says nothing about access, and stays only while a legal hold covers it.
    superseded_at timestamptz,
    -- The person whose details were erased while the system still listed it: it goes once it is closed.
    erased_person_id bigint,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, provider, account_key),
    FOREIGN KEY (workspace_id, provider)
        REFERENCES system_account_sources (workspace_id, provider) ON DELETE CASCADE,
    CHECK (last_listed_at >= first_listed_at),
    CHECK (closed_at > last_listed_at),
    CHECK (closed_at IS NULL OR superseded_at IS NULL),
    CHECK (blocked_at IS NULL OR blocked)
);
