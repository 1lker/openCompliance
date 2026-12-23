-- Marking a person as left can close their app membership with it. The departure keeps what was closed, so undoing
-- a wrong mark puts the same membership back with the risks and remediation tasks it owned, and it keeps who chose
-- to leave the membership open. An undone departure is also closed with rejoined_at, as a return is; undone_at tells
-- the two apart: the person never left.
ALTER TABLE policy_directory_person_departures
    ADD COLUMN closed_member_id text,
    ADD COLUMN closed_role workspace_role,
    ADD COLUMN closed_presets member_preset[],
    ADD COLUMN closed_custom_role_id text,
    ADD COLUMN closed_risk_ids bigint[],
    ADD COLUMN closed_remediation_task_ids bigint[],
    ADD COLUMN membership_kept_by_member_id text,
    ADD COLUMN undone_at timestamptz,
    ADD COLUMN undone_by_member_id text,
    ADD CONSTRAINT policy_directory_person_departures_closed_membership_check CHECK (
        num_nonnulls(closed_member_id, closed_role, closed_presets, closed_risk_ids,
                     closed_remediation_task_ids) IN (0, 5)
        AND (closed_custom_role_id IS NULL OR closed_member_id IS NOT NULL)
        AND (closed_member_id IS NULL OR membership_kept_by_member_id IS NULL)
    ),
    ADD CONSTRAINT policy_directory_person_departures_undone_check CHECK (
        num_nonnulls(undone_at, undone_by_member_id) IN (0, 2)
        AND (undone_at IS NULL OR rejoined_at IS NOT NULL)
    );

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L)',
        installed, 'people_departure_undone'
    );
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_program_record_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_program_record_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_program_record_check CHECK (
             CASE WHEN kind = %L
                 THEN program_record IS NOT NULL AND jsonb_typeof(program_record) = ''object''
                 ELSE (%s)
             END)',
        'people_departure_undone', installed
    );
END $$;
