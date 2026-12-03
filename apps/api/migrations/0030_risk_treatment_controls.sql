CREATE TABLE risk_treatment_controls (
    workspace_id text NOT NULL,
    risk_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    risk_revision integer NOT NULL CHECK (risk_revision > 0),
    control_id bigint NOT NULL,
    control_revision integer NOT NULL CHECK (control_revision > 0),
    -- Revision 1 is held by each original record.
    later_risk_revision integer GENERATED ALWAYS AS (NULLIF(risk_revision, 1)) STORED,
    later_control_revision integer GENERATED ALWAYS AS (NULLIF(control_revision, 1)) STORED,
    linked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    linked_by_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, risk_id, id),
    UNIQUE (workspace_id, risk_id, risk_revision, control_id, control_revision),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id),
    FOREIGN KEY (workspace_id, risk_id, later_risk_revision)
        REFERENCES program_risk_revisions (workspace_id, risk_id, revision),
    FOREIGN KEY (workspace_id, control_id, later_control_revision)
        REFERENCES program_control_revisions (workspace_id, control_id, revision)
);
