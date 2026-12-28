-- What a past day needs to know and the records of today forget: a mapping or a policy link that was
-- taken back keeps its first start and loses the days it was off, and a repository's scope decision
-- replaces the one before it. Triggers keep the former dates, whichever code writes the records. Dates
-- lost before this migration stay lost.

-- The days a control was not mapped to the requirement, before it was mapped again.
CREATE TABLE framework_requirement_mapping_gaps (
    workspace_id text NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    mapping_id bigint NOT NULL,
    unmapped_at timestamptz NOT NULL,
    mapped_at timestamptz NOT NULL CHECK (mapped_at >= unmapped_at),
    PRIMARY KEY (workspace_id, mapping_id, unmapped_at),
    FOREIGN KEY (workspace_id, mapping_id)
        REFERENCES framework_requirement_mappings (workspace_id, id) ON DELETE CASCADE
);

-- The days a policy was not linked to the control, before the unlink was undone.
CREATE TABLE program_policy_control_link_gaps (
    workspace_id text NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    link_id bigint NOT NULL,
    unlinked_at timestamptz NOT NULL,
    linked_at timestamptz NOT NULL CHECK (linked_at >= unlinked_at),
    PRIMARY KEY (workspace_id, link_id, unlinked_at),
    FOREIGN KEY (workspace_id, link_id)
        REFERENCES program_policy_control_links (workspace_id, id) ON DELETE CASCADE
);

CREATE FUNCTION note_mapping_gap() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO framework_requirement_mapping_gaps (workspace_id, mapping_id, unmapped_at, mapped_at)
    VALUES (OLD.workspace_id, OLD.id, OLD.unmapped_at, GREATEST(OLD.unmapped_at, statement_timestamp()));
    RETURN NULL;
END
$$;
CREATE TRIGGER framework_requirement_mapped_again
    AFTER UPDATE OF unmapped_at ON framework_requirement_mappings
    FOR EACH ROW WHEN (OLD.unmapped_at IS NOT NULL AND NEW.unmapped_at IS NULL)
    EXECUTE FUNCTION note_mapping_gap();

CREATE FUNCTION note_policy_link_gap() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO program_policy_control_link_gaps (workspace_id, link_id, unlinked_at, linked_at)
    VALUES (OLD.workspace_id, OLD.id, OLD.unlinked_at, GREATEST(OLD.unlinked_at, statement_timestamp()));
    RETURN NULL;
END
$$;
CREATE TRIGGER program_policy_control_linked_again
    AFTER UPDATE OF unlinked_at ON program_policy_control_links
    FOR EACH ROW WHEN (OLD.unlinked_at IS NOT NULL AND NEW.unlinked_at IS NULL)
    EXECUTE FUNCTION note_policy_link_gap();

-- The former times a repository was selected. The present one is in the repository's own row.
CREATE TABLE connector_repositories_chosen_before (
    workspace_id text NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    provider text NOT NULL,
    repository_id text NOT NULL,
    since timestamptz NOT NULL,
    until timestamptz NOT NULL CHECK (until >= since),
    PRIMARY KEY (workspace_id, provider, repository_id, since, until)
);

-- The arguments are the provider, the column of the repository's ID and the one that says since when a
-- repository without a dated decision is known.
CREATE FUNCTION note_repository_chosen_before() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    since timestamptz := COALESCE(OLD.decided_at, (to_jsonb(OLD) ->> TG_ARGV[2])::timestamptz);
    until timestamptz := statement_timestamp();
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.decision IS NOT DISTINCT FROM 'selected' AND NEW.decided_at IS NOT DISTINCT FROM OLD.decided_at THEN
            RETURN NULL;
        END IF;
        until := COALESCE(NEW.decided_at, until);
    END IF;
    -- A workspace that is being deleted takes its repositories along.
    INSERT INTO connector_repositories_chosen_before (workspace_id, provider, repository_id, since, until)
    SELECT id, TG_ARGV[0], to_jsonb(OLD) ->> TG_ARGV[1], since, until
    FROM workspaces WHERE id = OLD.workspace_id AND since < until
    ON CONFLICT DO NOTHING;
    RETURN NULL;
END
$$;
CREATE TRIGGER github_repositories_chosen_before
    AFTER DELETE OR UPDATE OF decision, decided_at ON github_repositories
    FOR EACH ROW WHEN (OLD.decision = 'selected')
    EXECUTE FUNCTION note_repository_chosen_before('github', 'repository_id', 'observed_at');
CREATE TRIGGER gitlab_projects_chosen_before
    AFTER DELETE OR UPDATE OF decision, decided_at ON gitlab_projects
    FOR EACH ROW WHEN (OLD.decision = 'selected')
    EXECUTE FUNCTION note_repository_chosen_before('gitlab', 'project_id', 'last_seen_at');
CREATE TRIGGER bitbucket_repositories_chosen_before
    AFTER DELETE OR UPDATE OF decision, decided_at ON bitbucket_repositories
    FOR EACH ROW WHEN (OLD.decision = 'selected')
    EXECUTE FUNCTION note_repository_chosen_before('bitbucket', 'repository_uuid', 'last_seen_at');
CREATE TRIGGER azure_devops_repositories_chosen_before
    AFTER DELETE OR UPDATE OF decision, decided_at ON azure_devops_repositories
    FOR EACH ROW WHEN (OLD.decision = 'selected')
    EXECUTE FUNCTION note_repository_chosen_before('azure_devops', 'repository_id', 'last_seen_at');

-- The former times a repository was out of scope or in no connected account, with the columns of
-- `connector_repositories_left`, which keeps the latest. Leaving again ends the wait for its next run.
CREATE TABLE connector_repositories_left_before (
    workspace_id text NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    provider text NOT NULL,
    repository_id text NOT NULL,
    left_at timestamptz NOT NULL,
    returned_at timestamptz NOT NULL CHECK (returned_at >= left_at),
    dropped_at timestamptz NOT NULL CHECK (dropped_at >= returned_at),
    PRIMARY KEY (workspace_id, provider, repository_id, left_at, returned_at)
);

CREATE FUNCTION note_repository_left_before() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO connector_repositories_left_before
        (workspace_id, provider, repository_id, left_at, returned_at, dropped_at)
    VALUES (OLD.workspace_id, OLD.provider, OLD.repository_id, OLD.left_at, OLD.returned_at,
            GREATEST(OLD.returned_at, LEAST(OLD.dropped_at, NEW.left_at)))
    ON CONFLICT DO NOTHING;
    RETURN NULL;
END
$$;
CREATE TRIGGER connector_repositories_left_again AFTER UPDATE OF left_at ON connector_repositories_left
    FOR EACH ROW WHEN (OLD.returned_at IS NOT NULL AND NEW.left_at IS DISTINCT FROM OLD.left_at)
    EXECUTE FUNCTION note_repository_left_before();

-- As in 0611, with the former times.
CREATE OR REPLACE FUNCTION connector_repository_left(
    workspace text, provider_name text, target text, result text, read_at timestamptz,
    at_time timestamptz
) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM (
            SELECT latest.left_at, latest.returned_at FROM connector_repositories_left latest
            WHERE latest.workspace_id = workspace AND latest.provider = provider_name
              AND latest.repository_id = split_part(target, '#', 1)
            UNION ALL
            SELECT former.left_at, former.returned_at FROM connector_repositories_left_before former
            WHERE former.workspace_id = workspace AND former.provider = provider_name
              AND former.repository_id = split_part(target, '#', 1)
        ) known
        WHERE known.left_at <= at_time
          AND (known.returned_at IS NULL OR known.returned_at > at_time
               OR (read_at <= known.returned_at
                   AND NOT (provider_name = 'github' AND position('#' IN target) > 0
                            AND result IN ('failed', 'insufficient_evidence'))))
    )
$$;

-- The former times an AWS account was connected beside the first one, until `over_at`: added again,
-- which replaces its dates, or named by the AWS settings, which ends its row.
CREATE TABLE aws_accounts_before (
    workspace_id text NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    account_id text NOT NULL,
    added_at timestamptz NOT NULL,
    removed_at timestamptz,
    over_at timestamptz NOT NULL,
    PRIMARY KEY (workspace_id, account_id, added_at, over_at)
);

CREATE FUNCTION note_aws_account_before() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    replaced_at timestamptz := statement_timestamp();
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.added_at = OLD.added_at THEN
            RETURN NULL;
        END IF;
        replaced_at := NEW.added_at;
    END IF;
    -- A workspace that is being deleted takes its accounts along.
    INSERT INTO aws_accounts_before (workspace_id, account_id, added_at, removed_at, over_at)
    SELECT id, OLD.account_id, OLD.added_at, OLD.removed_at, replaced_at
    FROM workspaces WHERE id = OLD.workspace_id
    ON CONFLICT DO NOTHING;
    RETURN NULL;
END
$$;
CREATE TRIGGER aws_accounts_added_again AFTER DELETE OR UPDATE OF added_at ON aws_accounts
    FOR EACH ROW EXECUTE FUNCTION note_aws_account_before();

-- Every time an account was connected. One that is over says nothing after `over_at`.
CREATE VIEW aws_account_times AS
    SELECT workspace_id, account_id, added_at, removed_at, NULL::timestamptz AS over_at
    FROM aws_accounts
    UNION ALL
    SELECT workspace_id, account_id, added_at, removed_at, over_at FROM aws_accounts_before;

-- `linked_failures_ended` reads them too.
DO $$
DECLARE
    installed text := pg_get_functiondef('linked_failures_ended(text,text,text,timestamptz)'::regprocedure);
    source CONSTANT text := 'FROM aws_accounts account';
    moment CONSTANT text := 'AND (account.removed_at < at_time';
BEGIN
    IF position(source IN installed) = 0 OR position(moment IN installed) = 0 THEN
        RAISE EXCEPTION 'linked_failures_ended does not read the AWS accounts as expected';
    END IF;
    EXECUTE replace(replace(installed, source, 'FROM aws_account_times account'), moment,
        'AND (account.over_at IS NULL OR account.over_at >= at_time) ' || moment);
END $$;
