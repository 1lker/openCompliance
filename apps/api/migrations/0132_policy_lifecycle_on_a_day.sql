-- The policy lifecycle on a given UTC day, from only the records made before a given time. A
-- framework's readiness as of a closed audit period's last day judges its policies with it, so a
-- revision reviewed, published or retired after that day does not change the figure.
--
-- The view program_policy_revision_lifecycle stays the only definition of the states: it is this
-- function on today, with every record.
CREATE FUNCTION program_policy_revision_lifecycle_on(on_day date, recorded_before timestamptz)
RETURNS TABLE (workspace_id text, policy_id bigint, revision integer, state policy_lifecycle_state)
LANGUAGE sql STABLE AS $$
SELECT draft.workspace_id, draft.policy_id, draft.revision,
    (CASE
        WHEN publication.revision IS NOT NULL AND policy.retired_at < recorded_before THEN 'retired'
        WHEN publication.effective_from > on_day THEN 'approved'
        WHEN publication.revision = in_force.revision THEN 'in_force'
        WHEN publication.revision IS NOT NULL THEN 'superseded'
        WHEN review.decision = 'approved' THEN 'approved'
        WHEN review.decision = 'changes_requested' THEN 'changes_requested'
        WHEN submission.revision IS NOT NULL THEN 'in_review'
        ELSE 'draft'
    END)::policy_lifecycle_state AS state
FROM program_policy_revisions draft
JOIN program_policies policy ON (policy.workspace_id, policy.id) = (draft.workspace_id, draft.policy_id)
LEFT JOIN program_policy_reviews review
    ON (review.workspace_id, review.policy_id, review.revision) = (draft.workspace_id, draft.policy_id, draft.revision)
   AND review.reviewed_at < recorded_before
LEFT JOIN program_policy_submissions submission
    ON (submission.workspace_id, submission.policy_id, submission.revision) = (draft.workspace_id, draft.policy_id, draft.revision)
   AND submission.submitted_at < recorded_before
LEFT JOIN program_policy_publications publication
    ON (publication.workspace_id, publication.policy_id, publication.revision) = (draft.workspace_id, draft.policy_id, draft.revision)
   AND publication.published_at < recorded_before
LEFT JOIN LATERAL (
    SELECT current.revision FROM program_policy_publications current
    WHERE (current.workspace_id, current.policy_id) = (draft.workspace_id, draft.policy_id)
      AND current.effective_from <= on_day AND current.published_at < recorded_before
    ORDER BY current.effective_from DESC, current.revision DESC LIMIT 1
) in_force ON TRUE
WHERE draft.created_at < recorded_before
$$;

CREATE OR REPLACE VIEW program_policy_revision_lifecycle AS
SELECT lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision, lifecycle.state
FROM program_policy_revision_lifecycle_on(
    (statement_timestamp() AT TIME ZONE 'UTC')::date, 'infinity'::timestamptz
) lifecycle;
