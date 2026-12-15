CREATE TYPE control_applicability AS ENUM ('applicable', 'excluded');

CREATE TABLE program_controls (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    objective text NOT NULL CHECK (length(objective) BETWEEN 1 AND 2000),
    scope text NOT NULL CHECK (length(scope) BETWEEN 1 AND 2000),
    owner_member_id text NOT NULL,
    applicability control_applicability NOT NULL,
    applicability_rationale text CHECK (length(applicability_rationale) BETWEEN 1 AND 2000),
    next_review_on date NOT NULL CHECK (next_review_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    CHECK (applicability <> 'excluded' OR applicability_rationale IS NOT NULL)
);
