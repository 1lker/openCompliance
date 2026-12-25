-- Which GitHub each App installation is on: github.com, a GitHub Enterprise Cloud with data
-- residency, or a company's own GitHub Enterprise Server. GitHub numbers installations and
-- repositories separately on each, so the same number from two of them names two different things.
-- An installation without a row was read before this migration, when only github.com could be.
--
-- The server writes the row when it starts with the connection, before the workspace needs to exist,
-- so nothing here references it.
CREATE TABLE github_installation_servers (
    workspace_id text NOT NULL,
    installation_id numeric(20, 0) NOT NULL CHECK (installation_id BETWEEN 1 AND 18446744073709551615),
    -- The host people open it at, with the port when it has one of its own.
    host text NOT NULL CHECK (length(host) BETWEEN 1 AND 300),
    -- When the server last started with this connection: the newest row names the GitHub the
    -- connection was used with before.
    connected_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, installation_id)
);

-- GitHub numbers organizations and repositories separately too, and a GitHub Enterprise Server counts
-- both from 1. A result on an organization names it as `organization/<number>` from now on, so a
-- decision on the repository with that number says nothing about the organization, and the other way
-- round. The check's own record stays as it was written.
UPDATE connector_check_records SET target_id = 'organization/' || target_id
WHERE provider = 'github' AND target_id NOT LIKE 'organization/%'
  AND rule_id IN ('github.org-2fa-required', 'github.members-without-2fa',
                  'github.outside-collaborators-without-2fa', 'github.org-owners-approved',
                  'github.accounts-linked-to-current-people',
                  'github.default-code-security-configuration');
UPDATE live_connector_heads head SET target_id = record.target_id
FROM connector_check_records record
WHERE (record.workspace_id, record.check_id) = (head.workspace_id, head.check_id)
  AND head.provider = 'github' AND record.target_id LIKE 'organization/%'
  AND head.target_id <> record.target_id;

-- An organization the connection had left. Only a repository has a member's decision.
UPDATE connector_repositories_left known SET repository_id = 'organization/' || known.repository_id
WHERE known.provider = 'github'
  AND NOT EXISTS (SELECT 1 FROM github_repositories repository
                  WHERE repository.workspace_id = known.workspace_id
                    AND repository.repository_id::text = known.repository_id)
  AND EXISTS (SELECT 1 FROM live_connector_heads head
              WHERE (head.workspace_id, head.provider, head.target_id)
                    = (known.workspace_id, 'github', 'organization/' || known.repository_id));
