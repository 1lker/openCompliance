-- Retention deletes a test result's record and keeps its `checks` row. With the record go the
-- test and the target, and so the answer to how long the result counted. Trends needs both: a past
-- day on which a deleted result still counted has no figure for the frameworks that read its test.
-- Neither column names what was checked.
CREATE TABLE deleted_connector_results (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    -- Both NULL for a result deleted before this table existed: its test is not known. A result a
    -- script reported for a custom test has the test alone.
    provider text CHECK (length(provider) BETWEEN 1 AND 64),
    rule_id text CHECK (length(rule_id) BETWEEN 1 AND 128),
    -- When a later run on its target replaced the result; NULL when none had, or when not known.
    replaced_at timestamptz,
    PRIMARY KEY (workspace_id, check_id),
    CHECK (provider IS NULL OR rule_id IS NOT NULL),
    FOREIGN KEY (workspace_id, check_id) REFERENCES checks (workspace_id, id) ON DELETE CASCADE
);

-- Results of a connector that no longer exists belong to no test a workspace can follow.
INSERT INTO deleted_connector_results (workspace_id, check_id)
SELECT gone.workspace_id, gone.id FROM checks gone
WHERE gone.tombstoned_at IS NOT NULL
  AND NOT EXISTS (
      SELECT 1 FROM removed_connector_check_records removed
      WHERE (removed.workspace_id, removed.check_id) = (gone.workspace_id, gone.id)
  );
