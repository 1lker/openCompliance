-- When the details of an entry in People were erased. An entry that was active again since holds newer
-- details, so the day counts only when it is not before the day the person left.
ALTER TABLE policy_directory_people ADD COLUMN details_erased_at timestamptz;

-- Members whose entry was cleared with their profile, by an erasure or by migration 0630.
UPDATE policy_directory_people person
SET details_erased_at = GREATEST(profile.tombstoned_at, person.left_at)
FROM workspace_member_profiles profile
WHERE (profile.workspace_id, profile.member_id) = (person.workspace_id, person.member_id)
  AND profile.tombstoned_at IS NOT NULL
  AND NOT person.active
  AND person.left_at <= profile.tombstoned_at
  AND person.display_name = left(person.member_id, 160)
  AND person.email IS NULL
  AND person.department IS NULL;

-- The erased person whose account the people source still listed. The account goes once the source drops it.
ALTER TABLE people_source_accounts ADD COLUMN erased_person_id bigint;
UPDATE people_source_accounts account
SET erased_person_id = person.id
FROM policy_directory_people person
WHERE person.workspace_id = account.workspace_id
  AND person.external_ref = account.provider || ':' || account.account_id
  AND person.details_erased_at IS NOT NULL
  AND NOT person.active;

-- A technical copy of a reply kept for repeated calls, without the details of one person. `person_id` names the
-- person in People and `name` is what their entry says now. The other people in the reply stay.
CREATE FUNCTION erase_person_in_reply(reply jsonb, person_id text, name text) RETURNS jsonb
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
    erased jsonb;
BEGIN
    IF jsonb_typeof(reply) = 'array' THEN
        RETURN (SELECT COALESCE(jsonb_agg(erase_person_in_reply(item, person_id, name) ORDER BY place), '[]'::jsonb)
                FROM jsonb_array_elements(reply) WITH ORDINALITY AS listed(item, place));
    ELSIF jsonb_typeof(reply) <> 'object' THEN
        RETURN reply;
    END IF;
    SELECT COALESCE(jsonb_object_agg(key, erase_person_in_reply(value, person_id, name)), '{}'::jsonb)
    INTO erased FROM jsonb_each(reply);
    IF reply->>'id' = person_id AND reply ?& ARRAY['displayName', 'externalRef', 'joinedOn'] THEN
        erased := erased || jsonb_build_object('displayName', name, 'email', NULL, 'department', NULL,
            'externalRef', NULL, 'appAccount', NULL, 'appAccountEmail', NULL);
    ELSIF reply->>'personId' = person_id AND reply ?& ARRAY['displayName', 'email'] THEN
        erased := erased || jsonb_build_object('displayName', name, 'email', NULL);
    ELSIF reply->>'personId' = person_id AND reply ? 'personDisplayName' THEN
        erased := erased || jsonb_build_object('personDisplayName', name, 'personEmail', NULL);
    END IF;
    RETURN erased;
END $$;

-- Whether details of an erased person are still in such copies. Nothing is cleared here: a manager
-- finishes the erasure from a privacy request, which an open legal hold refuses as any other.
ALTER TABLE policy_directory_people ADD COLUMN erasure_unfinished boolean NOT NULL DEFAULT false;
UPDATE policy_directory_people person
SET erasure_unfinished = true
WHERE person.details_erased_at IS NOT NULL
  AND EXISTS (
      SELECT 1 FROM policy_distribution_requests saved
      WHERE saved.workspace_id = person.workspace_id
        AND strpos(saved.response_json::text, '"' || person.id || '"') > 0
        AND saved.response_json
            IS DISTINCT FROM erase_person_in_reply(saved.response_json, person.id::text, person.display_name));
