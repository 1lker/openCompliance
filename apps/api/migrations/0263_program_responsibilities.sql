-- Program responsibilities: who is accountable for each standing part of the security program.
-- Every change is a new revision, so the table is also the dated history an auditor reads. A
-- responsibility with no row reads at revision 0 with its shipped name and description and no
-- holder.
CREATE TABLE program_responsibility_changes (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id),
    responsibility text NOT NULL CHECK (
        responsibility IN (
            'program', 'information_security', 'infrastructure', 'people_operations', 'privacy'
        )
    ),
    revision integer NOT NULL CHECK (revision >= 1),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    description text NOT NULL CHECK (length(description) BETWEEN 1 AND 2000),
    holder_member_id text CHECK (length(holder_member_id) BETWEEN 1 AND 64),
    previous_holder_member_id text CHECK (length(previous_holder_member_id) BETWEEN 1 AND 64),
    changed_by_member_id text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL,
    UNIQUE (workspace_id, responsibility, revision),
    UNIQUE (workspace_id, changed_by_member_id, request_id)
);

CREATE INDEX program_responsibility_changes_history
    ON program_responsibility_changes (workspace_id, changed_at DESC, id DESC);
