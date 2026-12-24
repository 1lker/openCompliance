-- An emergency change merged on GitHub may be approved afterwards. The approval is recorded here by
-- a member and names the approver's GitHub account by its immutable ID, as GitHub reported it. A
-- later approval replaces an earlier one.
CREATE TABLE github_retrospective_approvals (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    repository_id numeric(20, 0) NOT NULL CHECK (repository_id BETWEEN 1 AND 18446744073709551615),
    pull_request numeric(20, 0) NOT NULL CHECK (pull_request BETWEEN 1 AND 18446744073709551615),
    approver_member_id text NOT NULL,
    approver_github_id numeric(20, 0) NOT NULL
        CHECK (approver_github_id BETWEEN 1 AND 18446744073709551615),
    approver_github_login text NOT NULL CHECK (length(approver_github_login) BETWEEN 1 AND 64),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    approved_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, repository_id, pull_request)
);

-- Emergency changes whose result can still change: no approval yet and days left, a setting still
-- unset, or labels that could not be read. Every scheduled job reads them again until they settle.
CREATE TABLE github_open_emergency_changes (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    repository_id numeric(20, 0) NOT NULL CHECK (repository_id BETWEEN 1 AND 18446744073709551615),
    pull_request numeric(20, 0) NOT NULL CHECK (pull_request BETWEEN 1 AND 18446744073709551615),
    check_id text NOT NULL,
    merged_at timestamptz NOT NULL,
    judged_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, repository_id, pull_request)
);

-- Keep every installed event kind: extend the live constraint instead of restating a list.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
                    CHECK ((%s) OR kind = ''github_retrospective_approved'')', installed);
END $$;
