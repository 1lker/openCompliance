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

-- Check the final graph of a statement, including multi-row changes. Serialize
-- competing assignments in the workspace before walking the manager chain.
CREATE FUNCTION check_directory_manager_chain() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM 1 FROM workspaces WHERE id = NEW.workspace_id FOR NO KEY UPDATE;
    IF EXISTS (
        WITH RECURSIVE chain(id) AS (
            SELECT NEW.manager_id
            UNION
            SELECT p.manager_id FROM policy_directory_people p
            JOIN chain ON p.id = chain.id
            WHERE p.workspace_id = NEW.workspace_id AND p.manager_id IS NOT NULL
        )
        SELECT 1 FROM chain WHERE id = NEW.id
    ) THEN
        RAISE EXCEPTION 'Directory manager cycle' USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER directory_manager_chain
AFTER INSERT OR UPDATE OF manager_id ON policy_directory_people
FOR EACH ROW WHEN (NEW.manager_id IS NOT NULL)
EXECUTE FUNCTION check_directory_manager_chain();
