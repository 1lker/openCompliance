-- Risks an operator created from the starter risk library. Each entry of the library is adopted
-- at most once per workspace; an adopted risk stays a draft until its first reassessment, the
-- revision recorded here. A revision that only hands the risk to another owner is no reassessment.
CREATE TABLE starter_risk_adoptions (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    library_version integer NOT NULL CHECK (library_version > 0),
    owner_member_id text NOT NULL,
    request_digest text NOT NULL,
    recorded_by_member_id text NOT NULL,
    request_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, recorded_by_member_id, request_id),
    FOREIGN KEY (workspace_id) REFERENCES workspaces (id)
);

CREATE TABLE starter_risk_adoption_entries (
    workspace_id text NOT NULL,
    adoption_id bigint NOT NULL,
    position integer NOT NULL CHECK (position >= 0),
    library_entry_id text NOT NULL CHECK (
        length(library_entry_id) BETWEEN 1 AND 64 AND library_entry_id ~ '^[a-z0-9]+(-[a-z0-9]+)*$'
    ),
    -- The library entry as it was adopted.
    library_entry jsonb NOT NULL CHECK (jsonb_typeof(library_entry) = 'object'),
    risk_id bigint NOT NULL,
    reassessed_revision integer CHECK (reassessed_revision > 1),
    PRIMARY KEY (workspace_id, adoption_id, position),
    UNIQUE (workspace_id, library_entry_id),
    UNIQUE (workspace_id, risk_id),
    FOREIGN KEY (workspace_id, adoption_id) REFERENCES starter_risk_adoptions (workspace_id, id),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id)
);
