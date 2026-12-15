-- Inbound security questionnaires and the answer library they draw on.
--
-- The answer library holds reviewed answers to questions customers ask again and again. A
-- questionnaire is a file a customer sent, split into its questions in file order. Each question
-- carries an answer and where the answer came from: a library entry, a paragraph of a published
-- policy, or a person. A machine suggestion is never sent out: only an approved answer is exported,
-- and the questionnaire is completed only when every question is approved.

CREATE TABLE questionnaire_answers (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    id bigint GENERATED ALWAYS AS IDENTITY,
    request_id text NOT NULL,
    question text NOT NULL CHECK (btrim(question) <> '' AND length(question) <= 2000),
    answer text NOT NULL CHECK (btrim(answer) <> '' AND length(answer) <= 16000),
    -- Raised by every edit, so a stale edit is refused instead of overwriting a newer one.
    revision integer NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by_member_id text NOT NULL CHECK (btrim(created_by_member_id) <> ''),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_by_member_id text NOT NULL CHECK (btrim(updated_by_member_id) <> ''),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    archived_at timestamptz,
    search tsvector GENERATED ALWAYS AS (
        to_tsvector('english'::regconfig, question || ' ' || answer)
    ) STORED,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id)
);

CREATE INDEX questionnaire_answers_search ON questionnaire_answers USING gin (search);

CREATE TABLE security_questionnaires (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    id bigint GENERATED ALWAYS AS IDENTITY,
    request_id text NOT NULL,
    title text NOT NULL CHECK (btrim(title) <> '' AND length(title) <= 160),
    -- The customer or prospect who sent it.
    requester text NOT NULL CHECK (btrim(requester) <> '' AND length(requester) <= 160),
    due_on date,
    -- A digest of the uploaded file, so a retried upload with the same requestId is recognised.
    file_digest text NOT NULL CHECK (file_digest ~ '^[0-9a-f]{64}$'),
    created_by_member_id text NOT NULL CHECK (btrim(created_by_member_id) <> ''),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    completed_by_member_id text,
    completed_at timestamptz,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    CHECK ((completed_by_member_id IS NULL) = (completed_at IS NULL))
);

CREATE TABLE security_questionnaire_questions (
    workspace_id text NOT NULL,
    questionnaire_id bigint NOT NULL,
    -- The question's place in the file, from 1.
    position integer NOT NULL CHECK (position > 0),
    section text CHECK (section IS NULL OR (btrim(section) <> '' AND length(section) <= 160)),
    question text NOT NULL CHECK (btrim(question) <> '' AND length(question) <= 2000),
    answer text CHECK (answer IS NULL OR (btrim(answer) <> '' AND length(answer) <= 16000)),
    -- open: no answer yet; suggested: filled from the library or a policy and not reviewed;
    -- drafted: written or edited by a person; approved: reviewed and ready to send.
    state text NOT NULL DEFAULT 'open'
        CHECK (state IN ('open', 'suggested', 'drafted', 'approved')),
    source text CHECK (source IN ('library', 'policy')),
    source_answer_id bigint,
    source_policy_id bigint,
    source_policy_revision integer,
    revision integer NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_by_member_id text,
    updated_at timestamptz,
    PRIMARY KEY (workspace_id, questionnaire_id, position),
    FOREIGN KEY (workspace_id, questionnaire_id) REFERENCES security_questionnaires (workspace_id, id),
    FOREIGN KEY (workspace_id, source_answer_id) REFERENCES questionnaire_answers (workspace_id, id),
    FOREIGN KEY (workspace_id, source_policy_id, source_policy_revision)
        REFERENCES program_policy_revisions (workspace_id, policy_id, revision),
    CHECK ((state = 'open') = (answer IS NULL)),
    CHECK ((updated_by_member_id IS NULL) = (updated_at IS NULL)),
    CHECK (state <> 'suggested' OR source IS NOT NULL),
    CHECK ((source = 'library') = (source_answer_id IS NOT NULL)),
    CHECK ((source = 'policy') = (source_policy_id IS NOT NULL)),
    CHECK ((source_policy_id IS NULL) = (source_policy_revision IS NULL))
);

-- A completed questionnaire is what was sent to the customer: neither it nor any of its questions
-- changes again, whoever writes. Questions are inserted only with their questionnaire.
CREATE FUNCTION security_questionnaire_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.completed_at IS NOT NULL THEN
        RAISE EXCEPTION 'security questionnaire % is completed', OLD.id USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.completed_at IS NOT NULL AND EXISTS (
        SELECT 1 FROM security_questionnaire_questions question
        WHERE (question.workspace_id, question.questionnaire_id) = (OLD.workspace_id, OLD.id)
          AND question.state <> 'approved'
    ) THEN
        RAISE EXCEPTION 'security questionnaire % has unapproved answers', OLD.id
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER security_questionnaires_guarded
    BEFORE UPDATE OR DELETE ON security_questionnaires
    FOR EACH ROW EXECUTE FUNCTION security_questionnaire_guard();

CREATE FUNCTION security_questionnaire_question_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'security questionnaire questions are not deleted' USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF (NEW.workspace_id, NEW.questionnaire_id, NEW.position, NEW.section, NEW.question)
           IS DISTINCT FROM (OLD.workspace_id, OLD.questionnaire_id, OLD.position, OLD.section, OLD.question) THEN
            RAISE EXCEPTION 'a security questionnaire question keeps its text and place'
                USING ERRCODE = '55000';
        END IF;
        IF EXISTS (
            SELECT 1 FROM security_questionnaires questionnaire
            WHERE (questionnaire.workspace_id, questionnaire.id) = (OLD.workspace_id, OLD.questionnaire_id)
              AND questionnaire.completed_at IS NOT NULL
        ) THEN
            RAISE EXCEPTION 'security questionnaire % is completed', OLD.questionnaire_id
                USING ERRCODE = '55000';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER security_questionnaire_questions_guarded
    BEFORE UPDATE OR DELETE ON security_questionnaire_questions
    FOR EACH ROW EXECUTE FUNCTION security_questionnaire_question_guard();
