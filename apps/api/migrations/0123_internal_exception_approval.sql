-- Check exceptions are decided by an internal approver (the approval capability), no longer by
-- the external reviewer. Each decision records the role its decider held when deciding: every
-- decision recorded before this migration was made by an external reviewer, since the decision
-- route admitted only that role, so those keep their decider and read "reviewer".
ALTER TABLE check_exception_decisions
    ADD COLUMN decided_as workspace_role NOT NULL DEFAULT 'reviewer',
    -- The proposer or owner approved without an independent approver; every view and export
    -- shows the mark.
    ADD COLUMN single_operator boolean NOT NULL DEFAULT false,
    -- Only an internal approver or, before this migration, an external reviewer decided one.
    ADD CONSTRAINT check_exception_decisions_decided_as_check
        CHECK (decided_as IN ('operator', 'reviewer')),
    ADD CONSTRAINT check_exception_decisions_single_operator_check
        CHECK (NOT single_operator OR (decision = 'approved' AND decided_as = 'operator'));

ALTER TABLE check_exception_decisions ALTER COLUMN decided_as SET DEFAULT 'operator';

-- A decision event names the exception it decided, so the activity log reads its proposer and the
-- rule that allowed it. Events recorded before this migration name none.
ALTER TABLE access_events DROP CONSTRAINT access_events_check_exception_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_check_exception_target_check CHECK (
    kind NOT IN ('check_exception_proposed', 'check_exception_approved', 'check_exception_rejected', 'check_exception_retest_linked')
    OR (check_id IS NOT NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL
        AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
        AND (audit_item_id IS NULL
             OR (kind IN ('check_exception_approved', 'check_exception_rejected')
                 AND audit_item_id ~ '^[1-9][0-9]*$')))
);
