-- Internal members (role operator) hold presets of the permission matrix; external members hold
-- none. Every existing internal member becomes Administrator plus Compliance manager, which
-- together grant every capability an operator had, so nothing changes for current installs.
CREATE TYPE member_preset AS ENUM (
    'administrator',
    'compliance_manager',
    'control_owner',
    'contributor'
);

ALTER TABLE workspace_members
    ADD COLUMN presets member_preset[] NOT NULL DEFAULT '{}';

UPDATE workspace_members
SET presets = ARRAY['administrator', 'compliance_manager']::member_preset[]
WHERE role = 'operator';

ALTER TABLE workspace_members
    ADD CONSTRAINT workspace_members_presets_by_role
        CHECK ((role = 'operator') = (cardinality(presets) > 0));

-- An internal member added or made internal without presets gets the presets every internal
-- member held before presets existed; a member who becomes external loses theirs.
CREATE FUNCTION workspace_members_presets() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.role <> 'operator' THEN
        NEW.presets := '{}';
    ELSIF cardinality(NEW.presets) = 0 THEN
        NEW.presets := ARRAY['administrator', 'compliance_manager']::member_preset[];
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER workspace_members_presets BEFORE INSERT OR UPDATE OF role, presets
    ON workspace_members
    FOR EACH ROW EXECUTE FUNCTION workspace_members_presets();

-- A role change records the presets before and after it; a change of presets alone is a role
-- change too.
ALTER TABLE access_events
    ADD COLUMN previous_presets member_preset[],
    ADD COLUMN presets member_preset[],
    DROP CONSTRAINT access_events_role_change_check,
    ADD CONSTRAINT access_events_role_change_check CHECK (
        CASE WHEN kind = 'member_role_changed'
        THEN actor_member_id IS NOT NULL AND previous_role IS NOT NULL AND role IS NOT NULL
            AND (previous_role <> role OR previous_presets IS DISTINCT FROM presets)
        WHEN kind = 'member_added' THEN actor_member_id IS NOT NULL AND previous_role IS NULL AND role IS NOT NULL
        ELSE previous_role IS NULL
        END
    );
