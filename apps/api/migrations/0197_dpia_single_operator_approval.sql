-- Allow a workspace with only one active operator to approve a DPIA screening override or
-- DPIA record with an explicit single_operator mark ("No independent approver").
-- When single_operator is false, the database continues to require approver_member_id <> actor.
-- When single_operator is true, approver_member_id must name the actor themselves.

ALTER TABLE processing_activity_dpia_screenings
    ADD COLUMN single_operator boolean NOT NULL DEFAULT false,
    DROP CONSTRAINT processing_activity_dpia_screenings_check,
    ADD CONSTRAINT processing_activity_dpia_screenings_approver_check CHECK (
        (NOT single_operator AND (approver_member_id IS NULL OR approver_member_id <> screened_by_member_id))
        OR (single_operator AND approver_member_id IS NOT NULL AND approver_member_id = screened_by_member_id)
    );

ALTER TABLE processing_activity_dpias
    ADD COLUMN single_operator boolean NOT NULL DEFAULT false,
    DROP CONSTRAINT processing_activity_dpias_check,
    ADD CONSTRAINT processing_activity_dpias_approver_check CHECK (
        (NOT single_operator AND approver_member_id <> recorded_by_member_id)
        OR (single_operator AND approver_member_id = recorded_by_member_id)
    );
