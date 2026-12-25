-- An import into the answer library can be corrected and undone.
--
-- An answer that an import replaced is kept here with its own origin, so that undoing the import
-- brings it back. was_edited says that someone had edited it since it was imported itself.
CREATE TABLE questionnaire_answer_replacements (
    workspace_id text NOT NULL,
    import_id bigint NOT NULL,
    answer_id bigint NOT NULL,
    answer text NOT NULL CHECK (btrim(answer) <> ''),
    previous_import_id bigint,
    previous_import_revision integer,
    was_edited boolean NOT NULL,
    PRIMARY KEY (workspace_id, import_id, answer_id),
    FOREIGN KEY (workspace_id, import_id)
        REFERENCES questionnaire_answer_imports (workspace_id, id),
    FOREIGN KEY (workspace_id, answer_id) REFERENCES questionnaire_answers (workspace_id, id),
    FOREIGN KEY (workspace_id, previous_import_id)
        REFERENCES questionnaire_answer_imports (workspace_id, id),
    CHECK ((previous_import_id IS NULL) = (previous_import_revision IS NULL))
);

-- The revision rises with every correction of the customer or the date.
ALTER TABLE questionnaire_answer_imports
    ADD COLUMN revision integer NOT NULL DEFAULT 1 CHECK (revision > 0),
    ADD COLUMN updated_by_member_id text,
    ADD COLUMN updated_at timestamptz,
    ADD COLUMN undone_by_member_id text,
    ADD COLUMN undone_at timestamptz,
    ADD CONSTRAINT questionnaire_answer_imports_updated_check
        CHECK ((updated_by_member_id IS NULL) = (updated_at IS NULL)),
    ADD CONSTRAINT questionnaire_answer_imports_undone_check
        CHECK ((undone_by_member_id IS NULL) = (undone_at IS NULL));

CREATE INDEX questionnaire_answers_import_idx ON questionnaire_answers (workspace_id, import_id)
    WHERE import_id IS NOT NULL;
