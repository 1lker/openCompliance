-- The one-time code of the link that creates a deployment's first administrator in the browser.
-- The server writes a new one at each start while no workspace has an administrator, and the
-- setup that uses it, or any other new administrator, deletes it. Only its digest is stored.
CREATE TABLE first_setup_token (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

-- An administrator made any other way, such as with `issue-access`, ends the setup link, so a
-- link printed earlier never works again, even if the deployment later has no operator.
CREATE FUNCTION first_setup_token_end() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM first_setup_token;
    RETURN NULL;
END;
$$;
CREATE TRIGGER workspace_members_end_first_setup
    AFTER INSERT OR UPDATE OF role ON workspace_members
    FOR EACH ROW
    WHEN (NEW.role = 'operator' AND NEW.workspace_id NOT IN ('demo', 'approval-example'))
    EXECUTE FUNCTION first_setup_token_end();
