-- Answers taken over from questionnaires the company answered before.
--
-- Each import names who the answers were given to and when, so an old answer in the library can be
-- told from a new one. The file itself is not kept. import_revision is the revision the import
-- wrote: an entry with a higher one was edited since.
CREATE TABLE questionnaire_answer_imports (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    id bigint GENERATED ALWAYS AS IDENTITY,
    request_id text NOT NULL,
    -- The customer or prospect the answers were given to.
    given_to text NOT NULL CHECK (btrim(given_to) <> '' AND length(given_to) <= 160),
    answered_on date NOT NULL,
    file_name text NOT NULL CHECK (btrim(file_name) <> '' AND length(file_name) <= 255),
    -- A digest of the file and of what was accepted from it, so a retry with the same requestId is
    -- recognised.
    content_digest text NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    added integer NOT NULL CHECK (added >= 0),
    replaced integer NOT NULL CHECK (replaced >= 0),
    created_by_member_id text NOT NULL CHECK (btrim(created_by_member_id) <> ''),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id)
);

ALTER TABLE questionnaire_answers
    ADD COLUMN import_id bigint,
    ADD COLUMN import_revision integer,
    ADD CONSTRAINT questionnaire_answers_import_fkey FOREIGN KEY (workspace_id, import_id)
        REFERENCES questionnaire_answer_imports (workspace_id, id),
    ADD CONSTRAINT questionnaire_answers_import_check
        CHECK ((import_id IS NULL) = (import_revision IS NULL) AND import_revision <= revision);

-- Who the library's answer had been given to and when at the time a question took it: a later import
-- may replace the entry, and the question keeps the text it took.
ALTER TABLE security_questionnaire_questions
    ADD COLUMN source_origin jsonb,
    ADD CONSTRAINT security_questionnaire_questions_source_origin_check
        CHECK (source_origin IS NULL OR source IS NOT DISTINCT FROM 'library');
