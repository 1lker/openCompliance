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

-- The version the person answered with every answer right; null for a completion without questions. The person may
-- pass on a day somebody else already recorded a completion of theirs for: it then names the version too.
ALTER TABLE training_completions
    ADD COLUMN question_version integer,
    ADD CONSTRAINT training_completions_question_version_fkey
        FOREIGN KEY (workspace_id, training_id, question_version)
        REFERENCES training_question_versions (workspace_id, training_id, version);

-- The activity says that the questions changed (null when they were removed) and which version a person passed.
ALTER TABLE training_events
    ADD COLUMN question_version integer,
    ADD CONSTRAINT training_events_question_version_fkey
        FOREIGN KEY (workspace_id, training_id, question_version)
        REFERENCES training_question_versions (workspace_id, training_id, version),
    DROP CONSTRAINT training_events_kind_check,
    DROP CONSTRAINT training_events_check,
    ADD CONSTRAINT training_events_kind_check CHECK (kind IN (
        'created', 'changed', 'questions_changed', 'archived', 'completion_recorded', 'questions_passed',
        'completion_proof_added', 'completion_withdrawn'
    )),
    ADD CONSTRAINT training_events_check CHECK ((person_id IS NOT NULL) = (kind IN (
        'completion_recorded', 'questions_passed', 'completion_proof_added', 'completion_withdrawn'
    ))),
    ADD CONSTRAINT training_events_question_version_check CHECK (
        kind IN ('questions_changed', 'completion_recorded', 'questions_passed') OR question_version IS NULL
    ),
    ADD CONSTRAINT training_events_questions_passed_check CHECK (
        kind <> 'questions_passed' OR question_version IS NOT NULL
    );
