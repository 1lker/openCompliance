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
