-- What the connected systems said about each account over time, so "who was an administrator in May"
-- has an answer. The list under People keeps only the latest state. A period is what complete reads
-- said, never what may have been true between two of them.

-- Every complete read, also one that changed nothing. Time without one shows as time nobody knows about.
CREATE TABLE system_account_reads (
    workspace_id text NOT NULL,
    provider text NOT NULL,
    -- The digest of what was read, such as the organization, as in `system_account_sources`.
    scope text NOT NULL CHECK (length(scope) = 64),
    read_at timestamptz NOT NULL,
    -- The AWS accounts it covered, since one can be added or taken out while the connection stays.
    aws_accounts text[],
    PRIMARY KEY (workspace_id, provider, read_at),
    FOREIGN KEY (workspace_id, provider)
        REFERENCES system_account_sources (workspace_id, provider) ON DELETE CASCADE
);

-- One row for each stretch of reads that listed an account under the same name with the same roles and
-- the same state.
-- It outlives the account's row in `system_accounts`, which goes when the connection changes.
CREATE TABLE system_account_history (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    provider text NOT NULL,
    scope text NOT NULL CHECK (length(scope) = 64),
    account_key text NOT NULL CHECK (length(account_key) BETWEEN 1 AND 2000),
    -- What the system calls the account; null once the details of its person were erased.
    account text CHECK (length(account) BETWEEN 1 AND 2000),
    user_name text,
    display_name text,
    email text,
    linked_members text[] NOT NULL DEFAULT '{}',
    -- In order, so that two reads that name them differently compare equal.
    roles text[] NOT NULL DEFAULT '{}',
    reach text NOT NULL CHECK (reach IN ('high', 'usual', 'unknown')),
    blocked boolean NOT NULL,
    first_read_at timestamptz NOT NULL,
    last_read_at timestamptz NOT NULL,
    -- The next read when it did not cover the account, such as one of an AWS account taken out since. It
    -- says nothing about whether the account was still there.
    unread_since timestamptz,
    -- The next read when it covered the account and did not list it, but could not say that access ended,
    -- and the later read that could.
    unlisted_since timestamptz,
    closed_at timestamptz,
    -- The person whose details were erased while the system still listed the account like this.
    erased_person_id bigint,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, provider)
        REFERENCES system_account_sources (workspace_id, provider) ON DELETE CASCADE,
    CHECK (last_read_at >= first_read_at),
    CHECK (unread_since > last_read_at),
    CHECK (unlisted_since > last_read_at),
    CHECK (closed_at > unlisted_since),
    CHECK (closed_at IS NULL OR unlisted_since IS NOT NULL),
    CHECK (account IS NOT NULL
           OR (user_name IS NULL AND display_name IS NULL AND email IS NULL
               AND linked_members = '{}' AND roles = '{}'))
);
CREATE INDEX system_account_history_account
    ON system_account_history (workspace_id, provider, account_key, last_read_at DESC);

-- The history starts with the last complete read of each system. Its roles were not kept before, so
-- nothing is said about an earlier day.
INSERT INTO system_account_reads (workspace_id, provider, scope, read_at, aws_accounts)
SELECT workspace_id, provider, scope, read_at,
       CASE WHEN provider = 'aws' THEN ARRAY(
           SELECT DISTINCT split_part(account.account_key, '/', 1) FROM system_accounts account
           WHERE (account.workspace_id, account.provider, account.last_listed_at)
                 = (source.workspace_id, source.provider, source.read_at)
             AND position('/' IN account.account_key) > 0) END
FROM system_account_sources source WHERE read_at IS NOT NULL;

INSERT INTO system_account_history
    (workspace_id, provider, scope, account_key, account, user_name, display_name, email,
     linked_members, roles, reach, blocked, first_read_at, last_read_at, erased_person_id)
SELECT account.workspace_id, account.provider, source.scope, account.account_key, account.account,
       account.user_name, account.display_name, account.email, account.linked_members,
       ARRAY(SELECT DISTINCT role COLLATE "C" FROM unnest(account.roles) AS role ORDER BY 1),
       account.reach, account.blocked, source.read_at, source.read_at, account.erased_person_id
FROM system_accounts account
JOIN system_account_sources source USING (workspace_id, provider)
WHERE account.last_listed_at = source.read_at
  AND account.closed_at IS NULL AND account.superseded_at IS NULL;
