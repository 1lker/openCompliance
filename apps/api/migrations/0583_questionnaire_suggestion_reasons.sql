-- Why an answer was suggested, and answers an AI model drafted.
--
-- matched_topics holds the topics the question and its source share (IDs in topics.json of the
-- security_questionnaires module). It is empty when they matched on their words. An AI draft is a
-- suggestion like any other: a person approves it before it can be exported. draft_sources names
-- the records the model was given.
ALTER TABLE security_questionnaire_questions
    ADD COLUMN matched_topics text[] NOT NULL DEFAULT '{}',
    ADD COLUMN draft_sources jsonb,
    DROP CONSTRAINT security_questionnaire_questions_source_check,
    ADD CONSTRAINT security_questionnaire_questions_source_check
        CHECK (source IN ('library', 'policy', 'draft')),
    ADD CONSTRAINT security_questionnaire_questions_draft_sources_check
        CHECK ((source IS NOT DISTINCT FROM 'draft') = (draft_sources IS NOT NULL)),
    ADD CONSTRAINT security_questionnaire_questions_matched_topics_check
        CHECK (source IS NOT NULL OR matched_topics = '{}');
