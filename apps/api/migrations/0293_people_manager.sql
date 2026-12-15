-- A reporting line can only point to another directory person in this workspace.
ALTER TABLE policy_directory_people
    ADD COLUMN manager_id bigint,
    ADD CONSTRAINT directory_manager_not_self CHECK (manager_id <> id),
    ADD CONSTRAINT directory_manager FOREIGN KEY (workspace_id, manager_id)
        REFERENCES policy_directory_people (workspace_id, id)
        ON DELETE SET NULL (manager_id);

CREATE INDEX directory_manager_reports
    ON policy_directory_people (workspace_id, manager_id)
    WHERE manager_id IS NOT NULL;
