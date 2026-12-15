CREATE INDEX checks_workspace_latest ON checks (workspace_id, checked_at DESC, id);
