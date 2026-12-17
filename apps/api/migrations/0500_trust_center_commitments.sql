-- Security commitments the organisation states about itself on its public Trust Center, in order.
-- The organisation writes each one; no check derives or confirms it.
CREATE TABLE trust_center_commitments (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    position integer NOT NULL CHECK (position >= 0 AND position < 100),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 120),
    description text NOT NULL CHECK (length(description) BETWEEN 1 AND 600),
    PRIMARY KEY (workspace_id, position)
);
