-- An optional, additive role for internal members. Definitions are immutable while
-- assigned. The composite key prevents even accidental cross-workspace grants.
CREATE TABLE workspace_custom_roles (
    workspace_id text NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    id text NOT NULL DEFAULT gen_random_uuid()::text,
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 75),
    grants jsonb NOT NULL CHECK (jsonb_typeof(grants) = 'array' AND jsonb_array_length(grants) > 0),
    PRIMARY KEY (workspace_id, id)
);
CREATE UNIQUE INDEX workspace_custom_role_name ON workspace_custom_roles (workspace_id, lower(name));

ALTER TABLE workspace_members
    ADD COLUMN custom_role_id text,
    ADD FOREIGN KEY (workspace_id, custom_role_id) REFERENCES workspace_custom_roles(workspace_id, id),
    ADD CHECK (role = 'operator' OR custom_role_id IS NULL);

CREATE FUNCTION custom_role_grants(ws text, role_id text) RETURNS jsonb
LANGUAGE sql STABLE STRICT AS $$
    SELECT grants FROM workspace_custom_roles WHERE workspace_id = ws AND id = role_id
$$;

-- A single projection for session, token, assignment and notification readers.
CREATE VIEW effective_workspace_members AS
SELECT m.workspace_id, m.member_id, m.role, m.presets,
       custom_role_grants(m.workspace_id, m.custom_role_id) AS custom_grants,
       (SELECT r.name FROM workspace_custom_roles r
        WHERE r.workspace_id=m.workspace_id AND r.id=m.custom_role_id) AS custom_role_name
FROM workspace_members m;

ALTER TABLE access_events ADD COLUMN custom_role_change jsonb;
-- Extend the installed check so upgrades retain every earlier event kind.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';

    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format($ddl$
        ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
        CHECK ((%s) OR kind IN (
            'custom_role_created', 'custom_role_deleted', 'custom_role_assigned', 'custom_role_removed'
        ))
    $ddl$, previous_check);
END $$;

-- A built-in role/profile change must not silently retain earlier privileges.
-- Membership administration already logs the actor and ends the sessions.
CREATE FUNCTION clear_custom_role() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.custom_role_id IS NOT NULL AND
       (TG_OP = 'DELETE' OR OLD.role <> NEW.role OR OLD.presets <> NEW.presets) THEN
        INSERT INTO access_events (workspace_id, member_id, actor_member_id, kind, custom_role_change)
        SELECT OLD.workspace_id, OLD.member_id, NULLIF(current_setting('app.membership_actor', true), ''),
               'custom_role_removed', to_jsonb(r) - 'workspace_id'
        FROM workspace_custom_roles r WHERE workspace_id = OLD.workspace_id AND id = OLD.custom_role_id;
        IF TG_OP <> 'DELETE' THEN NEW.custom_role_id := NULL; END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER workspace_members_reset_custom_role BEFORE DELETE OR UPDATE OF role, presets
    ON workspace_members FOR EACH ROW EXECUTE FUNCTION clear_custom_role();
