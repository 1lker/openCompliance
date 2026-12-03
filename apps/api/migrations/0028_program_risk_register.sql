CREATE TYPE risk_level AS ENUM ('low', 'medium', 'high');
CREATE TYPE risk_treatment_strategy AS ENUM ('mitigate', 'accept', 'avoid', 'transfer');

CREATE TABLE program_risks (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    risk_statement text NOT NULL CHECK (length(risk_statement) BETWEEN 1 AND 2000),
    owner_member_id text NOT NULL,
    active_owner_member_id text,
    likelihood risk_level,
    impact risk_level,
    treatment_strategy risk_treatment_strategy,
    treatment_rationale text CHECK (length(treatment_rationale) BETWEEN 1 AND 2000),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    created_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    FOREIGN KEY (workspace_id, active_owner_member_id)
        REFERENCES workspace_members (workspace_id, member_id) ON DELETE SET NULL (active_owner_member_id),
    CHECK (active_owner_member_id IS NULL OR active_owner_member_id = owner_member_id),
    CHECK ((treatment_strategy IS NULL) = (treatment_rationale IS NULL))
);

CREATE INDEX program_risks_active_owner
    ON program_risks (workspace_id, active_owner_member_id) WHERE active_owner_member_id IS NOT NULL;

CREATE TABLE program_risk_scope_entries (
    workspace_id text NOT NULL,
    risk_id bigint NOT NULL,
    scope_entry_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, risk_id, scope_entry_id),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id),
    FOREIGN KEY (workspace_id, scope_entry_id) REFERENCES program_scope_entries (workspace_id, id)
);
