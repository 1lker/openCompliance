CREATE TYPE policy_lifecycle_state AS ENUM (
    'draft', 'in_review', 'changes_requested', 'approved', 'in_force', 'superseded', 'retired'
);

ALTER TABLE program_policies
    ADD COLUMN owner_member_id text,
    ADD COLUMN review_interval_months integer CHECK (review_interval_months > 0),
    ADD COLUMN retired_at timestamptz,
    ADD COLUMN retired_by_member_id text,
    ADD COLUMN retirement_request_id text,
    ADD CHECK (num_nonnulls(retired_at, retired_by_member_id, retirement_request_id) IN (0, 3));

UPDATE program_policies SET owner_member_id = created_by_member_id;
ALTER TABLE program_policies ALTER COLUMN owner_member_id SET NOT NULL;

ALTER TABLE program_policy_revisions
    ADD COLUMN change_class text CHECK (change_class IN ('material', 'minor')),
    ADD COLUMN change_reason text CHECK (length(change_reason) BETWEEN 1 AND 2000),
    ADD CHECK (change_class IS DISTINCT FROM 'minor' OR change_reason IS NOT NULL),
    ADD CHECK (revision > 1 OR change_class IS NULL);

CREATE TABLE program_policy_submissions (
    workspace_id text NOT NULL,
    policy_id bigint NOT NULL,
    revision integer NOT NULL,
    submitted_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    submitted_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, policy_id, revision),
    UNIQUE (workspace_id, policy_id, submitted_by_member_id, request_id),
    FOREIGN KEY (workspace_id, policy_id, revision) REFERENCES program_policy_revisions (workspace_id, policy_id, revision)
);

ALTER TABLE program_policy_reviews
    ADD COLUMN single_operator boolean NOT NULL DEFAULT false,
    ADD CHECK (NOT single_operator OR decision = 'approved');

ALTER TABLE program_policy_publications
    ADD COLUMN effective_from date,
    ADD COLUMN next_review_on date,
    ADD COLUMN supersedes_revision integer CHECK (supersedes_revision > 0),
    ADD COLUMN approval_recorded boolean NOT NULL DEFAULT true,
    ADD CHECK (next_review_on IS NULL OR next_review_on > effective_from),
    ADD CHECK (supersedes_revision < revision);

UPDATE program_policy_publications publication
SET effective_from = (publication.published_at AT TIME ZONE 'UTC')::date,
    approval_recorded = false,
    supersedes_revision = (
        SELECT max(earlier.revision) FROM program_policy_publications earlier
        WHERE (earlier.workspace_id, earlier.policy_id) = (publication.workspace_id, publication.policy_id)
          AND earlier.revision < publication.revision
    );
ALTER TABLE program_policy_publications ALTER COLUMN effective_from SET NOT NULL;

CREATE INDEX program_policy_publications_effective
    ON program_policy_publications (workspace_id, policy_id, effective_from DESC, revision DESC);

CREATE TABLE program_policy_periodic_reviews (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    policy_id bigint NOT NULL,
    revision integer NOT NULL,
    next_review_on date NOT NULL,
    note text NOT NULL CHECK (length(note) BETWEEN 1 AND 2000),
    reviewed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    reviewed_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, policy_id, reviewed_by_member_id, request_id),
    FOREIGN KEY (workspace_id, policy_id, revision) REFERENCES program_policy_publications (workspace_id, policy_id, revision)
);

CREATE INDEX program_policy_periodic_reviews_recent
    ON program_policy_periodic_reviews (workspace_id, policy_id, revision, id DESC);

-- The only definition of policy lifecycle states. "In force" and "superseded"
-- follow effective dates against the database clock in UTC.
CREATE VIEW program_policy_revision_lifecycle AS
SELECT draft.workspace_id, draft.policy_id, draft.revision,
    (CASE
        WHEN publication.revision IS NOT NULL AND policy.retired_at IS NOT NULL THEN 'retired'
        WHEN publication.effective_from > clock.today THEN 'approved'
        WHEN publication.revision = in_force.revision THEN 'in_force'
        WHEN publication.revision IS NOT NULL THEN 'superseded'
        WHEN review.decision = 'approved' THEN 'approved'
        WHEN review.decision = 'changes_requested' THEN 'changes_requested'
        WHEN submission.revision IS NOT NULL THEN 'in_review'
        ELSE 'draft'
    END)::policy_lifecycle_state AS state
FROM program_policy_revisions draft
JOIN program_policies policy ON (policy.workspace_id, policy.id) = (draft.workspace_id, draft.policy_id)
CROSS JOIN (SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date AS today) clock
LEFT JOIN program_policy_reviews review
    ON (review.workspace_id, review.policy_id, review.revision) = (draft.workspace_id, draft.policy_id, draft.revision)
LEFT JOIN program_policy_submissions submission
    ON (submission.workspace_id, submission.policy_id, submission.revision) = (draft.workspace_id, draft.policy_id, draft.revision)
LEFT JOIN program_policy_publications publication
    ON (publication.workspace_id, publication.policy_id, publication.revision) = (draft.workspace_id, draft.policy_id, draft.revision)
LEFT JOIN LATERAL (
    SELECT current.revision FROM program_policy_publications current
    WHERE (current.workspace_id, current.policy_id) = (draft.workspace_id, draft.policy_id)
      AND current.effective_from <= clock.today
    ORDER BY current.effective_from DESC, current.revision DESC LIMIT 1
) in_force ON TRUE;

-- The only definition of when an in-force policy is due for review: the day
-- after its next review date, in UTC.
CREATE VIEW program_policy_review_schedule AS
SELECT lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision AS in_force_revision,
    publication.effective_from,
    COALESCE(latest.next_review_on, publication.next_review_on) AS next_review_on,
    COALESCE(latest.next_review_on, publication.next_review_on) < (statement_timestamp() AT TIME ZONE 'UTC')::date AS review_due
FROM program_policy_revision_lifecycle lifecycle
JOIN program_policy_publications publication USING (workspace_id, policy_id, revision)
LEFT JOIN LATERAL (
    SELECT periodic.next_review_on FROM program_policy_periodic_reviews periodic
    WHERE (periodic.workspace_id, periodic.policy_id, periodic.revision) = (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
    ORDER BY periodic.id DESC LIMIT 1
) latest ON TRUE
WHERE lifecycle.state = 'in_force';
