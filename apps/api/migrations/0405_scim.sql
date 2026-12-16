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
    actor_member_id text NOT NULL,
    token_id bigint,
    resource_id bigint NOT NULL,
    member_id text,
    group_id bigint,
    previous_presets member_preset[],
    presets member_preset[],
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

ALTER TABLE api_tokens ADD CONSTRAINT api_tokens_scim_only CHECK (
    NOT ('scim' = ANY(scopes)) OR scopes = ARRAY['scim']::text[]
);

-- The stable group key is the authority. An IdP cannot write this column.
ALTER TABLE scim_groups ADD COLUMN preset member_preset CHECK (
    preset IN ('compliance_manager', 'control_owner', 'approver', 'contributor')
);
ALTER TABLE scim_users ADD COLUMN applied_presets member_preset[] NOT NULL DEFAULT '{}';

-- Configuration history survives group removal and pruning of recent sync activity.
CREATE TABLE scim_mapping_history (
    workspace_id text NOT NULL REFERENCES workspaces(id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    group_id bigint NOT NULL,
    actor_member_id text NOT NULL,
    token_id bigint,
    previous_preset member_preset,
    preset member_preset,
    changed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, token_id) REFERENCES api_tokens(workspace_id, id),
    CHECK (previous_preset IS DISTINCT FROM preset)
);

-- Extend the installed checks, retaining the rules for every existing event.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid='access_events'::regclass AND conname='access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
        CHECK ((%s) OR kind IN (''scim_sync'', ''scim_contact_changed'', ''scim_mapping_changed''))', installed);

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid='access_events'::regclass AND conname='access_events_api_token_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_api_token_target_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_api_token_target_check
        CHECK (CASE WHEN kind IN (''scim_sync'', ''scim_contact_changed'') THEN api_token_id IS NOT NULL
                    WHEN kind IN (''member_added'', ''member_role_changed'', ''access_revoked'')
                         AND api_token_id IS NOT NULL THEN true
                    ELSE (%s) END)', installed);
END $$;
