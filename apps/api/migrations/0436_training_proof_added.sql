-- A proof document added to a completion that had none is an entry of the training's activity, so
-- it stays known who attached the evidence and when.
ALTER TABLE training_events
    DROP CONSTRAINT training_events_kind_check,
    DROP CONSTRAINT training_events_check,
    ADD CONSTRAINT training_events_kind_check CHECK (kind IN (
        'created', 'changed', 'archived', 'completion_recorded', 'completion_proof_added',
        'completion_withdrawn'
    )),
    ADD CONSTRAINT training_events_check CHECK ((person_id IS NOT NULL) = (kind IN (
        'completion_recorded', 'completion_proof_added', 'completion_withdrawn'
    )));
