-- More AWS accounts read beside the connection's own one (the account in the AWS settings). Each
-- has its own read-only role, which the connection's source identity assumes, so no credential is
-- stored here: AWS documents that an external ID is not a secret, and it is cleared on removal
-- all the same. A removed account keeps its row, so its last results stop counting.
CREATE TABLE aws_accounts (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    account_id text NOT NULL CHECK (account_id ~ '^[0-9]{12}$'),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 80 AND name = btrim(name)),
    role_arn text NOT NULL CHECK (
        length(role_arn) <= 2048 AND split_part(role_arn, ':', 5) = account_id
    ),
    external_id text CHECK (length(external_id) BETWEEN 2 AND 1224),
    -- Null reads every Region enabled for the account.
    regions text[] CHECK (cardinality(regions) > 0),
    added_by_member_id text NOT NULL,
    added_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    removed_by_member_id text,
    removed_at timestamptz,
    PRIMARY KEY (workspace_id, account_id),
    CHECK ((removed_at IS NULL) = (removed_by_member_id IS NULL)),
    CHECK ((removed_at IS NULL) = (external_id IS NOT NULL))
);
CREATE UNIQUE INDEX aws_accounts_name
    ON aws_accounts (workspace_id, lower(name)) WHERE removed_at IS NULL;

-- One collection reads every connected account and records one run for each. Whether all of them
-- were read in full; null on a run recorded before, which read the only account there was.
ALTER TABLE aws_runs ADD COLUMN collection_complete boolean
    CHECK (complete OR collection_complete IS NOT TRUE);
CREATE INDEX aws_runs_account_latest ON aws_runs (workspace_id, account_id, id DESC);

DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L))',
        previous_check,
        'aws_account_added', 'aws_account_removed'
    );
END $$;
