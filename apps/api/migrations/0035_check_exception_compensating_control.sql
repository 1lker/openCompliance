ALTER TABLE check_exception_proposals
    ADD COLUMN compensating_control_id bigint,
    ADD COLUMN compensating_control_revision integer CHECK (compensating_control_revision > 0),
    -- Revision 1 is held by the original control row.
    ADD COLUMN later_control_revision integer GENERATED ALWAYS AS (NULLIF(compensating_control_revision, 1)) STORED,
    ADD CONSTRAINT check_exception_compensating_control_pair CHECK (
        (compensating_control_id IS NULL) = (compensating_control_revision IS NULL)
    ),
    ADD FOREIGN KEY (workspace_id, compensating_control_id) REFERENCES program_controls (workspace_id, id),
    ADD FOREIGN KEY (workspace_id, compensating_control_id, later_control_revision)
        REFERENCES program_control_revisions (workspace_id, control_id, revision);
