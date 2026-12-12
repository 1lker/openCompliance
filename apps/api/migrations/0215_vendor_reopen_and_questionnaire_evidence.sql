-- Allow reopening an ended vendor back to proposed (recording the reason on the reopen revision),
-- and record in-app questionnaire answers on a vendor review so an operator's saved questionnaire
-- draft counts as examined questionnaire evidence.
ALTER TYPE vendor_change ADD VALUE IF NOT EXISTS 'reopened';

ALTER TABLE vendor_revisions
    ADD COLUMN reopen_reason text CHECK (length(reopen_reason) BETWEEN 1 AND 2000);

-- The view's columns were fixed when it was created; it takes the new column at its end.
CREATE OR REPLACE VIEW vendor_current AS
SELECT DISTINCT ON (workspace_id, vendor_id) *
FROM vendor_revisions
ORDER BY workspace_id, vendor_id, revision DESC;

ALTER TABLE vendor_reviews
    ADD COLUMN questionnaire_answers jsonb
    CHECK (
        questionnaire_answers IS NULL
        OR (
            jsonb_typeof(questionnaire_answers) = 'object'
            AND questionnaire_answers <> '{}'::jsonb
        )
    );
