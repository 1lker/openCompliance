-- Track whether a publication or periodic review supplied an explicit next_review_on
-- override. Existing rows with a stored next_review_on keep explicit_next_review = true
-- so their explicit dates are preserved across migration and interval changes.
ALTER TABLE program_policy_publications
    ADD COLUMN explicit_next_review boolean NOT NULL DEFAULT false;

UPDATE program_policy_publications
SET explicit_next_review = (next_review_on IS NOT NULL);

ALTER TABLE program_policy_publications
    ADD CHECK (NOT explicit_next_review OR next_review_on IS NOT NULL);

ALTER TABLE program_policy_periodic_reviews
    ADD COLUMN explicit_next_review boolean NOT NULL DEFAULT true;

-- The single formula for a policy revision's next review date:
-- 1. An explicit next review date always wins (from the latest periodic review if one
--    was recorded, otherwise from the revision's publication).
-- 2. Only when the latest review (or publication, if never reviewed) has no explicit
--    date does the policy's review interval compute the date from the last review date
--    in UTC or from the revision's effective date.
CREATE OR REPLACE FUNCTION program_policy_next_review_on(
    effective_from date,
    publication_next_review_on date,
    publication_explicit_next_review boolean,
    periodic_reviewed_at timestamptz,
    periodic_next_review_on date,
    periodic_explicit_next_review boolean,
    review_interval_months integer
) RETURNS date
LANGUAGE sql
STABLE
AS $$
    SELECT CASE
        WHEN periodic_reviewed_at IS NOT NULL THEN
            CASE
                WHEN periodic_explicit_next_review THEN periodic_next_review_on
                WHEN review_interval_months IS NOT NULL THEN
                    ((periodic_reviewed_at AT TIME ZONE 'UTC')::date
                     + make_interval(months => review_interval_months))::date
                ELSE NULL
            END
        WHEN publication_explicit_next_review THEN publication_next_review_on
        WHEN review_interval_months IS NOT NULL AND effective_from IS NOT NULL THEN
            (effective_from + make_interval(months => review_interval_months))::date
        ELSE NULL
    END
$$;

CREATE OR REPLACE VIEW program_policy_review_schedule AS
SELECT lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision AS in_force_revision,
    publication.effective_from,
    computed.next_review_on,
    computed.next_review_on < (statement_timestamp() AT TIME ZONE 'UTC')::date AS review_due
FROM program_policy_revision_lifecycle lifecycle
JOIN program_policies policy
    ON (policy.workspace_id, policy.id) = (lifecycle.workspace_id, lifecycle.policy_id)
JOIN program_policy_publications publication
    ON (publication.workspace_id, publication.policy_id, publication.revision)
       = (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
LEFT JOIN LATERAL (
    SELECT periodic.next_review_on, periodic.reviewed_at, periodic.explicit_next_review
    FROM program_policy_periodic_reviews periodic
    WHERE (periodic.workspace_id, periodic.policy_id, periodic.revision)
        = (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
    ORDER BY periodic.id DESC LIMIT 1
) latest ON TRUE
CROSS JOIN LATERAL (
    SELECT program_policy_next_review_on(
        publication.effective_from,
        publication.next_review_on,
        publication.explicit_next_review,
        latest.reviewed_at,
        latest.next_review_on,
        COALESCE(latest.explicit_next_review, false),
        policy.review_interval_months
    ) AS next_review_on
) computed
WHERE lifecycle.state = 'in_force';

-- Snapshot the original creation request digest before the first in-place edit modifies
-- any draft revision (revision 1 or revision > 1) so exact retries of the creation request
-- keep replaying idempotently without overwriting created_by_member_id.
ALTER TABLE program_policy_revisions
    ADD COLUMN creation_digest bytea CHECK (creation_digest IS NULL OR octet_length(creation_digest) = 32);

-- Append-only record of every in-place draft edit: keeps original revision authorship
-- intact, enforces idempotency per (workspace, policy, editor, request_id), and records
-- every contributor who edited a draft in place for independent-approver checks.
CREATE TABLE program_policy_draft_edits (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    policy_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    edited_by_member_id text NOT NULL,
    edited_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, policy_id, edited_by_member_id, request_id),
    FOREIGN KEY (workspace_id, policy_id, revision)
        REFERENCES program_policy_revisions (workspace_id, policy_id, revision)
);

CREATE INDEX program_policy_draft_edits_revision
    ON program_policy_draft_edits (workspace_id, policy_id, revision, edited_by_member_id);

-- Append-only record of every reschedule of an approved future-scheduled publication:
-- keeps the original publisher, published_at, and request_id on program_policy_publications
-- intact while enforcing durable idempotency per reschedule request.
CREATE TABLE program_policy_publication_reschedules (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    policy_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    previous_effective_from date NOT NULL,
    effective_from date NOT NULL,
    previous_next_review_on date,
    next_review_on date,
    rescheduled_by_member_id text NOT NULL,
    rescheduled_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, policy_id, rescheduled_by_member_id, request_id),
    FOREIGN KEY (workspace_id, policy_id, revision)
        REFERENCES program_policy_publications (workspace_id, policy_id, revision)
);

CREATE INDEX program_policy_publication_reschedules_revision
    ON program_policy_publication_reschedules (workspace_id, policy_id, revision, id);
