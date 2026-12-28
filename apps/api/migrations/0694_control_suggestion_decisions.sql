-- What a person decided about a control suggested for a requirement of a framework: accepted, which
-- also maps it, or dismissed, so it is not suggested again. The reason
-- is worked out at the decision.
CREATE TABLE control_suggestion_decisions (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    requirement_id bigint NOT NULL,
    control_id bigint NOT NULL,
    accepted boolean NOT NULL,
    reason jsonb NOT NULL CHECK (jsonb_typeof(reason) = 'object'),
    decided_by_member_id text NOT NULL,
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, requirement_id, control_id),
    FOREIGN KEY (workspace_id, requirement_id) REFERENCES framework_pack_requirements (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id)
);

CREATE INDEX control_suggestion_decisions_request
    ON control_suggestion_decisions (workspace_id, decided_by_member_id, request_id);
CREATE INDEX control_suggestion_decisions_control
    ON control_suggestion_decisions (workspace_id, control_id);
