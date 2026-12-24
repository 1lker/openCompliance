-- Digests of the tokens that belong to the address a GitLab connection left, so that another address
-- gets a token of its own. NULL when they were not recorded.
ALTER TABLE gitlab_connections
    ADD COLUMN disconnected_token_digests bytea[];
