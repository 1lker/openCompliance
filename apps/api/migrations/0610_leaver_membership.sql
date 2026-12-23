-- Marking a person as left can close their app membership with it. The departure keeps what was closed, so undoing
-- a wrong mark puts the same membership back with the risks and remediation tasks it owned, and it keeps who chose
-- to leave the membership open. An undone departure is also closed with rejoined_at, as a return is; undone_at tells
-- the two apart: the person never left.
-- closed_at is the end of the membership that this departure made. It no longer matches the member's profile once the
-- membership was opened and ended again, and it is cleared when the directory ends the account itself: undoing the
-- departure then leaves the membership closed. account_member_id and same_person_ids hold what the email said on the
-- day, because the address can belong to somebody else later.
ALTER TABLE policy_directory_person_departures
    ADD COLUMN closed_member_id text,
    ADD COLUMN closed_at timestamptz,
    ADD COLUMN closed_role workspace_role,
    ADD COLUMN closed_presets member_preset[],
    ADD COLUMN closed_custom_role_id text,
    ADD COLUMN closed_risk_ids bigint[],
    ADD COLUMN closed_remediation_task_ids bigint[],
    ADD COLUMN membership_kept_by_member_id text,
    ADD COLUMN account_member_id text,
    ADD COLUMN same_person_ids bigint[],
    ADD COLUMN undone_at timestamptz,
    ADD COLUMN undone_by_member_id text,
    ADD CONSTRAINT policy_directory_person_departures_closed_membership_check CHECK (
        num_nonnulls(closed_member_id, closed_role, closed_presets, closed_risk_ids,
                     closed_remediation_task_ids) IN (0, 5)
        AND (closed_custom_role_id IS NULL OR closed_member_id IS NOT NULL)
        AND (closed_at IS NULL OR closed_member_id IS NOT NULL)
        AND (closed_member_id IS NULL OR membership_kept_by_member_id IS NULL)
    ),
    ADD CONSTRAINT policy_directory_person_departures_undone_check CHECK (
        num_nonnulls(undone_at, undone_by_member_id) IN (0, 2)
        AND (undone_at IS NULL OR rejoined_at IS NOT NULL)
    );

CREATE INDEX policy_directory_people_email
    ON policy_directory_people (workspace_id, lower(btrim(email))) WHERE email IS NOT NULL;

-- Every way to record a departure keeps the account the person signs in with, when they are linked to no member and
-- exactly one open membership has their email, and the other row in use for the same person.
CREATE FUNCTION remember_leaver_account() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.account_member_id := COALESCE(NEW.account_member_id, (
        SELECT min(member.member_id)
        FROM policy_directory_people person
        JOIN workspace_member_profiles profile
          ON profile.workspace_id = person.workspace_id AND profile.deactivated_at IS NULL
         AND lower(btrim(profile.contact_email)) = lower(btrim(person.email))
        JOIN workspace_members member
          ON (member.workspace_id, member.member_id) = (profile.workspace_id, profile.member_id)
        WHERE (person.workspace_id, person.id) = (NEW.workspace_id, NEW.person_id)
          AND person.member_id IS NULL
        HAVING count(*) = 1));
    NEW.same_person_ids := COALESCE(NEW.same_person_ids, ARRAY(
        SELECT other.id
        FROM policy_directory_people person
        JOIN policy_directory_people other
          ON other.workspace_id = person.workspace_id AND other.id <> person.id AND other.active
         AND lower(btrim(other.email)) = lower(btrim(person.email))
         AND (other.member_id IS NULL) <> (person.member_id IS NULL)
        WHERE (person.workspace_id, person.id) = (NEW.workspace_id, NEW.person_id)
        ORDER BY other.id));
    RETURN NEW;
END $$;

CREATE TRIGGER policy_directory_person_departures_remember_account
    BEFORE INSERT ON policy_directory_person_departures
    FOR EACH ROW EXECUTE FUNCTION remember_leaver_account();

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
