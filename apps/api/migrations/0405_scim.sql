-- Only resources created through SCIM are addressable by a provisioning token.
CREATE TABLE scim_users (
    workspace_id text NOT NULL REFERENCES workspaces(id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    member_id text NOT NULL,
    user_name text NOT NULL,
    external_id text,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, member_id),
    UNIQUE (workspace_id, external_id),
    FOREIGN KEY (workspace_id, member_id) REFERENCES workspace_member_profiles(workspace_id, member_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX scim_login ON scim_users(workspace_id, lower(user_name));

CREATE TABLE scim_groups (
    workspace_id text NOT NULL REFERENCES workspaces(id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    display_name text NOT NULL,
    external_id text,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, external_id)
);
CREATE UNIQUE INDEX scim_group_name ON scim_groups(workspace_id, lower(display_name));

CREATE TABLE scim_memberships (
    workspace_id text NOT NULL,
    group_id bigint NOT NULL,
    user_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, group_id, user_id),
    FOREIGN KEY (workspace_id, group_id) REFERENCES scim_groups(workspace_id, id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, user_id) REFERENCES scim_users(workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX scim_user_groups ON scim_memberships(workspace_id, user_id);

CREATE TABLE scim_events (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    token_id bigint NOT NULL,
    action text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, token_id) REFERENCES api_tokens(workspace_id, id)
);

-- Retention must also remove the upstream login and its group links.
CREATE FUNCTION scim_forget_user() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM scim_users WHERE workspace_id=NEW.workspace_id AND member_id=NEW.member_id;
    RETURN NEW;
END;
$$;
CREATE TRIGGER scim_profile_erased AFTER UPDATE OF tombstoned_at ON workspace_member_profiles
    FOR EACH ROW WHEN (NEW.tombstoned_at IS NOT NULL) EXECUTE FUNCTION scim_forget_user();
