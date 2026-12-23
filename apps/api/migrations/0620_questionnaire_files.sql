-- A customer's own questionnaire file, given back with the approved answers in its cells.
--
-- original_digest names the file in the private evidence store. It is kept only when the answers
-- can go back into it; original_problem says why it is not. A questionnaire uploaded before this
-- has neither. Each question names the cell its answer goes into and the choices of its dropdown.
ALTER TABLE security_questionnaires
    ADD COLUMN original_digest text CHECK (original_digest ~ '^[0-9a-f]{64}$'),
    ADD COLUMN original_name text CHECK (btrim(original_name) <> '' AND length(original_name) <= 255),
    ADD COLUMN original_problem text
        CHECK (original_problem IN ('not_excel', 'unsafe', 'no_answer_cells', 'no_storage')),
    ADD CONSTRAINT security_questionnaires_original_check
        CHECK ((original_digest IS NULL) = (original_name IS NULL)
               AND (original_digest IS NULL OR original_problem IS NULL));

CREATE INDEX security_questionnaires_original ON security_questionnaires (original_digest)
    WHERE original_digest IS NOT NULL;

ALTER TABLE security_questionnaire_questions
    ADD COLUMN answer_place jsonb,
    ADD COLUMN choices text[] NOT NULL DEFAULT '{}',
    ADD COLUMN choice text,
    ADD CONSTRAINT security_questionnaire_questions_choices_check
        CHECK (choices = '{}' OR answer_place IS NOT NULL),
    ADD CONSTRAINT security_questionnaire_questions_choice_check
        CHECK (choice IS NULL OR (answer IS NOT NULL AND choice = ANY (choices))),
    ADD CONSTRAINT security_questionnaire_questions_approved_choice_check
        CHECK (state <> 'approved' OR choices = '{}' OR choice IS NOT NULL);

-- The file is one more live reference to a stored object. The view keeps its columns, so
-- live_evidence_objects reads the new reference too.
DO $$
BEGIN
    EXECUTE 'CREATE OR REPLACE VIEW evidence_object_references (workspace_id, digest, live) AS '
        || rtrim(btrim(pg_get_viewdef('evidence_object_references'::regclass)), ';')
        || ' UNION ALL SELECT workspace_id, original_digest, true FROM security_questionnaires'
        || ' WHERE original_digest IS NOT NULL';
END $$;

-- Where an answer goes is part of the question: neither changes after the upload. Erasing a
-- visitor's contact details also lets go of the file they sent. Both guards keep every other
-- rule, those a later migration added included.
DO $$
DECLARE
    definition text;
    changed text;
BEGIN
    definition := pg_get_functiondef('security_questionnaire_question_guard()'::regprocedure);
    changed := replace(replace(definition,
        'NEW.section, NEW.question)', 'NEW.section, NEW.question, NEW.answer_place, NEW.choices)'),
        'OLD.section, OLD.question)', 'OLD.section, OLD.question, OLD.answer_place, OLD.choices)');
    IF length(changed) <> length(definition) + 2 * length(', NEW.answer_place, NEW.choices') THEN
        RAISE EXCEPTION 'Unknown questionnaire question guard';
    END IF;
    EXECUTE changed;

    definition := pg_get_functiondef('security_questionnaire_guard()'::regprocedure);
    changed := replace(replace(definition,
        'to_jsonb(NEW) - ''requester'' - ''requester_email''',
        'NEW.original_digest IS NULL AND to_jsonb(NEW) - ''requester'' - ''requester_email'' - ''original_digest'' - ''original_name'''),
        'to_jsonb(OLD) - ''requester'' - ''requester_email''',
        'to_jsonb(OLD) - ''requester'' - ''requester_email'' - ''original_digest'' - ''original_name''');
    IF length(changed) <> length(definition) + length('NEW.original_digest IS NULL AND ')
        + 2 * length(' - ''original_digest'' - ''original_name''') THEN
        RAISE EXCEPTION 'Unknown questionnaire guard';
    END IF;
    EXECUTE changed;
END $$;
