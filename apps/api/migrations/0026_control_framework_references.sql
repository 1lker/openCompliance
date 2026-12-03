CREATE TYPE control_framework AS ENUM ('soc2', 'iso27001', 'nist_csf', 'cis_controls');

CREATE TABLE control_framework_references (
    workspace_id text NOT NULL,
    control_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    control_revision integer NOT NULL CHECK (control_revision > 0),
    framework control_framework NOT NULL,
    edition text NOT NULL CHECK (
        length(edition) BETWEEN 1 AND 32 AND edition ~ '^[a-z0-9]+([._-][a-z0-9]+)*$'
    ),
    reference_code text NOT NULL CHECK (
        length(reference_code) BETWEEN 1 AND 64 AND reference_code ~ '^[A-Z0-9]+([._-][A-Z0-9]+)*$'
    ),
    mapped_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    mapped_by_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, control_id, id),
    UNIQUE (workspace_id, control_id, control_revision, framework, edition, reference_code),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id)
);
