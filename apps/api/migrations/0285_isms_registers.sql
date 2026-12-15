-- Each write appends a complete snapshot. A competing writer cannot claim the same revision.
CREATE SEQUENCE isms_register_record_ids;

CREATE TABLE isms_register_revisions (
    workspace_id text NOT NULL REFERENCES workspaces(id),
    record_id bigint NOT NULL DEFAULT nextval('isms_register_record_ids'),
    revision integer NOT NULL CHECK (revision > 0),
    kind text NOT NULL CHECK (kind IN ('context','parties','roles','metrics')),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    details text NOT NULL CHECK (length(details) BETWEEN 1 AND 2000),
    response text NOT NULL CHECK (length(response) BETWEEN 1 AND 2000),
    owner_member_id text NOT NULL,
    review_on date NOT NULL,
    status text NOT NULL CHECK (status IN ('draft','active','retired')),
    -- Keep the control names as they were when this revision was recorded.
    controls jsonb NOT NULL CHECK (jsonb_array_length(controls) <= 30),
    review_note text CHECK (revision > 1 AND length(review_note) BETWEEN 1 AND 2000 OR review_note IS NULL),
    actor_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL,
    PRIMARY KEY (workspace_id, record_id, revision),
    UNIQUE (workspace_id, actor_member_id, request_id)
);

ALTER SEQUENCE isms_register_record_ids OWNED BY isms_register_revisions.record_id;
CREATE INDEX isms_register_latest ON isms_register_revisions
    (workspace_id, kind, record_id, revision DESC);
