-- Compute an in-force policy's next review date from the current review interval
-- when one is set (measured from the latest periodic review date in UTC, or from
-- the revision's effective date when no periodic review has been recorded yet),
-- falling back to an explicitly recorded next_review_on when no interval is set.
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
    SELECT periodic.next_review_on, periodic.reviewed_at
    FROM program_policy_periodic_reviews periodic
    WHERE (periodic.workspace_id, periodic.policy_id, periodic.revision) = (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
    ORDER BY periodic.id DESC LIMIT 1
) latest ON TRUE
CROSS JOIN LATERAL (
    SELECT CASE
        WHEN policy.review_interval_months IS NOT NULL
            THEN (COALESCE((latest.reviewed_at AT TIME ZONE 'UTC')::date, publication.effective_from)
                  + make_interval(months => policy.review_interval_months))::date
        ELSE COALESCE(latest.next_review_on, publication.next_review_on)
    END AS next_review_on
) computed
WHERE lifecycle.state = 'in_force';

-- Distinguish periodic reviews that supplied an explicit next_review_on from those
-- that let the server compute next_review_on from the policy's review interval, so
-- exact retries replay idempotently even across UTC midnight or interval changes.
ALTER TABLE program_policy_periodic_reviews
    ADD COLUMN explicit_next_review boolean NOT NULL DEFAULT true;

-- Support idempotent in-place edits of unpublished drafts (including revision 1,
-- whose creation request_id stays NULL to preserve the revision = 1 check).
ALTER TABLE program_policy_revisions
    ADD COLUMN last_edit_member_id text,
    ADD COLUMN last_edit_request_id text,
    ADD COLUMN last_edit_digest bytea,
    ADD CHECK (
        (last_edit_member_id IS NULL) = (last_edit_request_id IS NULL)
        AND (last_edit_request_id IS NULL) = (last_edit_digest IS NULL)
    );
