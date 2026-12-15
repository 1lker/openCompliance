-- Append-only governance revisions for program policies (IAN-784): every owner or review-interval
-- change records a revision naming the actor, timestamp, previous and new owner, and review
-- interval, without creating a new policy document draft revision.

CREATE TABLE program_policy_governance_revisions (
    workspace_id text NOT NULL,
    policy_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    previous_owner_member_id text NOT NULL,
    owner_member_id text NOT NULL,
    previous_review_interval_months integer CHECK (previous_review_interval_months > 0),
    review_interval_months integer CHECK (review_interval_months > 0),
    changed_by_member_id text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text,
    request_digest bytea CHECK (request_digest IS NULL OR octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, policy_id, revision),
    FOREIGN KEY (workspace_id, policy_id) REFERENCES program_policies (workspace_id, id),
    CHECK ((request_id IS NULL) = (request_digest IS NULL))
);

CREATE UNIQUE INDEX program_policy_governance_revisions_request
    ON program_policy_governance_revisions (workspace_id, policy_id, changed_by_member_id, request_id)
    WHERE request_id IS NOT NULL;
