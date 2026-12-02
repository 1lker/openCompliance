CREATE TABLE workspaces (
    id text PRIMARY KEY
);

INSERT INTO workspaces (id) VALUES ('default'), ('demo');

ALTER TABLE checks ADD COLUMN workspace_id text NOT NULL DEFAULT 'default' REFERENCES workspaces (id);
ALTER TABLE observations ADD COLUMN workspace_id text NOT NULL DEFAULT 'default';

ALTER TABLE observations DROP CONSTRAINT observations_check_id_fkey;
ALTER TABLE checks DROP CONSTRAINT checks_pkey, ADD PRIMARY KEY (workspace_id, id);
ALTER TABLE observations
    DROP CONSTRAINT observations_pkey,
    ADD PRIMARY KEY (workspace_id, id),
    ADD FOREIGN KEY (workspace_id, check_id) REFERENCES checks (workspace_id, id) ON DELETE CASCADE;

ALTER TABLE checks ALTER COLUMN workspace_id DROP DEFAULT;
ALTER TABLE observations ALTER COLUMN workspace_id DROP DEFAULT;

DROP INDEX observations_check_order;
CREATE INDEX observations_check_order ON observations (workspace_id, check_id, recorded_at, id);

CREATE TYPE workspace_role AS ENUM ('operator', 'reviewer');

CREATE TABLE workspace_members (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    member_id text NOT NULL,
    role workspace_role NOT NULL,
    PRIMARY KEY (workspace_id, member_id)
);

CREATE TABLE review_grants (
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    check_id text NOT NULL,
    PRIMARY KEY (workspace_id, member_id, check_id),
    FOREIGN KEY (workspace_id, member_id) REFERENCES workspace_members (workspace_id, member_id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, check_id) REFERENCES checks (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX review_grants_check ON review_grants (workspace_id, check_id);

CREATE TABLE access_codes (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT (statement_timestamp() + interval '15 minutes'),
    FOREIGN KEY (workspace_id, member_id) REFERENCES workspace_members (workspace_id, member_id) ON DELETE CASCADE
);
CREATE INDEX access_codes_member ON access_codes (workspace_id, member_id);

CREATE TABLE sessions (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT (statement_timestamp() + interval '8 hours'),
    FOREIGN KEY (workspace_id, member_id) REFERENCES workspace_members (workspace_id, member_id) ON DELETE CASCADE
);
CREATE INDEX sessions_member ON sessions (workspace_id, member_id);

CREATE TABLE access_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    workspace_id text NOT NULL REFERENCES workspaces (id),
    member_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('access_issued', 'access_revoked', 'signed_in', 'signed_out', 'evidence_read', 'evidence_exported')),
    check_id text
);
