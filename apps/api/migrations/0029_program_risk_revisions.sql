CREATE TABLE program_risk_revisions (
    workspace_id text NOT NULL,
    risk_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision > 1),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    risk_statement text NOT NULL CHECK (length(risk_statement) BETWEEN 1 AND 2000),
    owner_member_id text NOT NULL,
    active_owner_member_id text,
    likelihood risk_level,
    impact risk_level,
    treatment_strategy risk_treatment_strategy,
    treatment_rationale text CHECK (length(treatment_rationale) BETWEEN 1 AND 2000),
    revised_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    revised_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, risk_id, revision),
    UNIQUE (workspace_id, risk_id, revised_by_member_id, request_id),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id),
    FOREIGN KEY (workspace_id, active_owner_member_id)
        REFERENCES workspace_members (workspace_id, member_id) ON DELETE SET NULL (active_owner_member_id),
    CHECK (active_owner_member_id IS NULL OR active_owner_member_id = owner_member_id),
    CHECK ((treatment_strategy IS NULL) = (treatment_rationale IS NULL))
);

CREATE INDEX program_risk_revisions_active_owner
    ON program_risk_revisions (workspace_id, active_owner_member_id) WHERE active_owner_member_id IS NOT NULL;

CREATE TABLE program_risk_revision_scope_entries (
    workspace_id text NOT NULL,
    risk_id bigint NOT NULL,
    revision integer NOT NULL,
    scope_entry_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, risk_id, revision, scope_entry_id),
    FOREIGN KEY (workspace_id, risk_id, revision) REFERENCES program_risk_revisions (workspace_id, risk_id, revision),
    FOREIGN KEY (workspace_id, scope_entry_id) REFERENCES program_scope_entries (workspace_id, id)
);

CREATE VIEW program_risk_snapshots AS
SELECT workspace_id, id AS risk_id, 1 AS revision, title, risk_statement, owner_member_id,
       likelihood, impact, treatment_strategy, treatment_rationale,
       created_at AS revised_at, created_by_member_id AS revised_by_member_id
FROM program_risks
UNION ALL
SELECT workspace_id, risk_id, revision, title, risk_statement, owner_member_id,
       likelihood, impact, treatment_strategy, treatment_rationale, revised_at, revised_by_member_id
FROM program_risk_revisions;
