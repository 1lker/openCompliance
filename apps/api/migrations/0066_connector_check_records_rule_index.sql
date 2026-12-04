-- The test catalog reads one rule's records of a workspace for its latest result and run history.
CREATE INDEX connector_check_records_rule ON connector_check_records (workspace_id, rule_id);
