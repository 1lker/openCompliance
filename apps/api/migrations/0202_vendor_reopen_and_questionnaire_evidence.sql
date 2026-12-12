-- Allow reopening an ended vendor back to proposed, and record in-app questionnaire answers on a
-- vendor review so an operator's saved questionnaire draft counts as examined questionnaire
-- evidence.
ALTER TYPE vendor_change ADD VALUE IF NOT EXISTS 'reopened';

ALTER TABLE vendor_reviews
    ADD COLUMN questionnaire_answers jsonb
    CHECK (
        questionnaire_answers IS NULL
        OR (
            jsonb_typeof(questionnaire_answers) = 'object'
            AND questionnaire_answers <> '{}'::jsonb
        )
    );
