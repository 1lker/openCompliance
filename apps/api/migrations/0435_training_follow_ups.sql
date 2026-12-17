-- A completion a program manager records can name its proof: an evidence document of the
-- workspace (a certificate, an export of the training tool), so the file keeps the access checks,
-- hashing and retention of every other uploaded document.
ALTER TABLE training_completions
    ADD COLUMN document_id bigint,
    ADD FOREIGN KEY (workspace_id, document_id) REFERENCES evidence_documents (workspace_id, id);

CREATE INDEX training_completions_document
    ON training_completions (workspace_id, document_id) WHERE document_id IS NOT NULL;

-- What happened to a training, in order: who created, changed or archived it, and who recorded or
-- withdrew whose completion. Rows are only added.
CREATE TABLE training_events (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    training_id bigint NOT NULL,
    kind text NOT NULL CHECK (kind IN (
        'created', 'changed', 'archived', 'completion_recorded', 'completion_withdrawn'
    )),
    member_id text NOT NULL CHECK (btrim(member_id) <> ''),
    person_id bigint,
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, training_id) REFERENCES trainings (workspace_id, id),
    FOREIGN KEY (workspace_id, person_id) REFERENCES policy_directory_people (workspace_id, id),
    CHECK ((person_id IS NOT NULL) = (kind IN ('completion_recorded', 'completion_withdrawn')))
);

CREATE INDEX training_events_training ON training_events (workspace_id, training_id, id DESC);
