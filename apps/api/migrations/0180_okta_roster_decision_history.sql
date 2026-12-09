-- Every Okta administrator roster decision, kept even when a later decision replaces or removes
-- the account's entry in okta_admin_roster. Activity names each decision through its ID.
CREATE TABLE okta_roster_decisions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    user_id text NOT NULL CHECK (user_id ~ '^[A-Za-z0-9]{1,64}$'),
    decision text NOT NULL CHECK (decision IN ('expected', 'excluded', 'removed')),
    reason text CHECK (reason IS NULL OR btrim(reason) <> ''),
    expires_on date,
    decided_by_member_id text NOT NULL CHECK (btrim(decided_by_member_id) <> ''),
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK ((decision = 'excluded') = (expires_on IS NOT NULL)),
    CHECK (decision <> 'excluded' OR reason IS NOT NULL)
);

CREATE INDEX okta_roster_decisions_workspace_user
    ON okta_roster_decisions (workspace_id, user_id, id DESC);

-- The latest login an Okta run read for each administrator account, so Activity names the account
-- by login when known instead of its Okta user ID.
CREATE TABLE okta_admin_accounts (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    user_id text NOT NULL CHECK (user_id ~ '^[A-Za-z0-9]{1,64}$'),
    login text CHECK (login IS NULL OR btrim(login) <> ''),
    read_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, user_id)
);

-- Seed known account logins from runs recorded before this migration.
INSERT INTO okta_admin_accounts (workspace_id, user_id, login, read_at)
SELECT DISTINCT ON (r.workspace_id, account->>'userId')
    r.workspace_id,
    account->>'userId',
    NULLIF(btrim(account->>'login'), ''),
    r.finished_at
FROM okta_runs r
CROSS JOIN LATERAL jsonb_array_elements(
    CASE
        WHEN jsonb_typeof(r.receipt->'inputs'->'accounts') = 'array'
        THEN r.receipt->'inputs'->'accounts'
        ELSE '[]'::jsonb
    END
) AS account
WHERE jsonb_typeof(account) = 'object'
  AND account->>'userId' ~ '^[A-Za-z0-9]{1,64}$'
  AND NULLIF(btrim(account->>'login'), '') IS NOT NULL
ORDER BY r.workspace_id, account->>'userId', r.id DESC
ON CONFLICT (workspace_id, user_id) DO NOTHING;
