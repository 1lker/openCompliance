-- Questions at the end of a training. Every changed set of questions is a new version that is kept, so a
-- completion can say which questions the person answered.
CREATE TABLE training_question_versions (
    workspace_id text NOT NULL,
    training_id bigint NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    -- [{"question": "...", "options": ["...", "..."], "answer": 0}]; `answer` is the right option's position.
    questions jsonb NOT NULL CHECK (
        jsonb_typeof(questions) = 'array' AND jsonb_array_length(questions) BETWEEN 1 AND 10
    ),
    created_by_member_id text NOT NULL CHECK (btrim(created_by_member_id) <> ''),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, training_id, version),
    FOREIGN KEY (workspace_id, training_id) REFERENCES trainings (workspace_id, id)
);

-- The version people answer now; null when the training asks nothing.
ALTER TABLE trainings
    ADD COLUMN question_version integer,
    ADD CONSTRAINT trainings_question_version_fkey FOREIGN KEY (workspace_id, id, question_version)
        REFERENCES training_question_versions (workspace_id, training_id, version);

-- The version the person answered with every answer right; null for a completion without questions.
ALTER TABLE training_completions
    ADD COLUMN question_version integer,
    ADD CONSTRAINT training_completions_question_version_fkey
        FOREIGN KEY (workspace_id, training_id, question_version)
        REFERENCES training_question_versions (workspace_id, training_id, version),
    ADD CONSTRAINT training_completions_question_version_check
        CHECK (question_version IS NULL OR self_attested);
