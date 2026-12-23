-- Activity for program changes that left no trace: a scope entry added, changed, retired or back in
-- scope, a framework turned on or off, a person added, marked as left or given another manager, an
-- access review started or signed off, or its repeat set up or stopped.
-- access_review_id, there since 0431, names the review; its system stays on the review. An export
-- of a signed-off review (evidence_exported) has always carried it too.
-- program_record is {"id": text, "displayName": text} for a framework, named as it was then, and
-- {"id": text, "previousId": text|null, "currentId": text|null} for a person: people are named from
-- the People register when the event is read, so no name stays behind here.
ALTER TABLE access_events ADD COLUMN program_record jsonb,
    ADD CONSTRAINT access_events_program_record_check CHECK (
        CASE WHEN kind IN ('framework_activated', 'framework_deactivated', 'people_person_added',
                           'people_person_left', 'people_manager_changed')
            THEN program_record IS NOT NULL AND jsonb_typeof(program_record) = 'object'
            ELSE program_record IS NULL
        END
    ),
    ADD CONSTRAINT access_events_access_review_target_check CHECK (
        CASE WHEN kind IN ('access_review_started', 'access_review_signed_off',
                           'access_review_repeat_started', 'access_review_repeat_stopped')
            THEN access_review_id IS NOT NULL
            ELSE access_review_id IS NULL OR kind = 'evidence_exported'
        END
    ),
    DROP CONSTRAINT access_events_scope_first_day_target_check,
    ADD CONSTRAINT access_events_scope_entry_target_check CHECK (
        (kind IN ('scope_entry_first_day_corrected', 'scope_entry_added', 'scope_entry_revised',
                  'scope_entry_retired', 'scope_entry_reentered')) = (scope_entry_id IS NOT NULL)
        AND (kind = 'scope_entry_first_day_corrected') = (scope_first_day_correction_id IS NOT NULL)
    ),
    ADD FOREIGN KEY (workspace_id, scope_entry_id) REFERENCES program_scope_entries (workspace_id, id);

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%s))',
        installed,
        (SELECT string_agg(quote_literal(kind), ', ') FROM unnest(ARRAY[
            'framework_activated', 'framework_deactivated', 'people_person_added', 'people_person_left',
            'people_manager_changed', 'scope_entry_added', 'scope_entry_revised', 'scope_entry_retired',
            'scope_entry_reentered', 'access_review_started', 'access_review_signed_off',
            'access_review_repeat_started', 'access_review_repeat_stopped'
        ]) kind)
    );
END $$;
