-- The connector tests each starter control names in the library of the running build, copied from
-- it every time the server starts. A control adopted from an entry is checked by these, so a test
-- the library gains later counts for it too. Not workspace data.
CREATE TABLE shipped_starter_control_tests (
    entry_id text NOT NULL,
    -- Without its version.
    rule_id text NOT NULL,
    -- When this installation first had the test in its library: days before it are judged without it.
    added_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (entry_id, rule_id)
);
