-- A test's owner: the member who answers for its failures. Without a row a test is owned by the
-- owner of its main control (the oldest control in use whose current revision names the test);
-- a row records the owner an operator chose instead, and who chose them when.
CREATE TABLE test_owners (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    rule_id text NOT NULL CHECK (rule_id <> ''),
    owner_member_id text NOT NULL CHECK (btrim(owner_member_id) <> ''),
    set_by_member_id text NOT NULL CHECK (btrim(set_by_member_id) <> ''),
    set_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, rule_id)
);
