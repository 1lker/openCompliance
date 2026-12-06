-- The latest people roster each HR connector read for a workspace, in the common roster shape the
-- people tests of other connectors read. A roster read in part is kept as read in part, so it
-- lists nobody and decides nothing. The roster holds no personal email, address, birth date or
-- pay.
CREATE TABLE hr_rosters (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    provider text NOT NULL CHECK (provider IN ('rippling')),
    as_of timestamptz NOT NULL,
    complete boolean NOT NULL,
    roster jsonb NOT NULL CHECK (jsonb_typeof(roster) = 'object'),
    PRIMARY KEY (workspace_id, provider)
);
CREATE INDEX hr_rosters_latest ON hr_rosters (workspace_id, as_of DESC);
